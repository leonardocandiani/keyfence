'use strict';
// Claude Code hook. One entry point, three events:
//
//   UserPromptSubmit  secrets pasted by the user are tainted (hash only) and, in
//                     "capture" mode, saved to the git-ignored .env under a name
//                     the agent uses from then on; "block" mode refuses the prompt.
//   PreToolUse        (0) a Bash command that references a captured variable gets
//                     its env file loaded first, so the value never appears in it;
//   PreToolUse        (1) reading a vault file (.env, credentials, ssh keys) is
//                     denied, because the content would land in the transcript;
//                     (2) a tainted secret leaving the machine is denied: network
//                     commands, inline interpreters calling HTTP, MCP tools, and
//                     writes to git-tracked files.
//   PostToolUse       secrets that show up in a tool's output are tainted too and
//                     replaced by their name before the agent sees the output.
//
// State lives in the OS temp dir, one file per session, holding SHA-256 prefixes,
// never values. Any internal error exits 0 without output: a broken guard must
// not stall the agent.

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { scan, shape, presignedSpans, maskPresigned } = require('./detect');
const { commonForm, FORMATTED, onlyPinnedPackage } = require('./forms');
const { entropy } = require('./entropy');
const config = require('./config');
const { WIN, slash, renameRetry } = require('./fsmode');

const MAX_SCAN = 2 * 1024 * 1024;
// A word waiting for the classifier is held for seconds, not hours: the job
// answers or settles it within ~35 s. Past this the job is dead and the word
// goes back to being judged by its shape alone.
const PENDING_MS = Number(process.env.KEYFENCE_PENDING_MS) || 120e3;
// Taint that comes from a heuristic, not from a known provider format, a typed
// credential field or the vault. It keeps a word from leaving the machine
// (network, external tools, commits) but never blocks work that stays here.
const WEAK_RULES = new Set(['pending', 'unclear', 'labeled', 'contextual', 'high-entropy']);
// A stored login, user or e-mail is the identity half of a credential, not a secret.
const IDENTITY_ROLE = /^(?:login|user|username|usuario|email|e_mail)(?:_\d+)?$/i;
// Fields where the user said "this is the password": any shape counts.
const EXPLICIT_ROLE = /^(?:password|senha|pass|pin)(?:_\d+)?$/i;
const NETWORK = /\b(curl|wget|http|https|xh|nc|ncat|socat|telnet|ftp|sftp|scp|rsync|ssh|gh\s|central-enviar|central-bruna|wacli\s+send|git\s+(?:commit|push|tag|notes|send-email)|aws\s|az\s|gcloud\s|doctl\s|vercel\s|flyctl\s|nc\s)\b|\b(node|bun|deno|python3?|ruby|php|perl)\b[^|;&]*\b(fetch|requests?|urllib|httpx|aiohttp|axios|got|undici|http\.request|https\.request|net\/http|file_get_contents|XMLHttpRequest|LWP|socket)\b/i;
const READER = /\b(cat|bat|less|more|head|tail|grep|egrep|fgrep|rg|ag|sed|awk|jq|yq|strings|xxd|hexdump|od|plutil|defaults\s+read|base64|nl|tac|python3?\s+-c|node\s+-e|ruby\s+-e|perl\s+-[en])\b/;
// The same readers in PowerShell (the primary shell of Claude Code on Windows):
// cmdlets, their aliases, .NET file reads and the Unix names PowerShell also runs.
const PS_READER = /\b(Get-Content|gc|type|cat|Select-String|sls|Format-Hex|fhx|Import-Csv|ConvertFrom-StringData|ReadAllText|ReadAllLines|ReadAllBytes|findstr|more|head|tail|grep|rg|jq|python3?\s+-c|node\s+-e)\b/i;
// Shell tools whose command line is judged for vault reads.
const SHELL_TOOLS = new Set(['Bash', 'PowerShell']);

// Tools that stay on this machine. Anything else (WebFetch, WebSearch, MCP,
// artifact publishing, tools added in future versions) is treated as leaving it.
const LOCAL_TOOLS = new Set(['Bash', 'Read', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'NotebookRead', 'Glob', 'Grep',
  'LS', 'Agent', 'Task', 'TodoWrite', 'TaskCreate', 'TaskUpdate', 'TaskList', 'TaskGet', 'TaskStop', 'TaskOutput',
  'Skill', 'ToolSearch', 'AskUserQuestion', 'EnterPlanMode', 'ExitPlanMode', 'Monitor', 'LSP', 'KillShell', 'BashOutput']);
// Writing a secret into source code is a leak waiting to happen, tracked or not:
// the script gets run, copied, pasted. Secrets belong in env files or stores.
const CODE_FILE = /\.(sh|bash|zsh|fish|js|mjs|cjs|ts|tsx|jsx|py|rb|php|pl|go|rs|java|kt|swift|cs|lua|ps1|bat|cmd|html|vue|svelte|yml|yaml|toml|json|md|txt|ipynb)$/i;

const GREP_WORD = /\b(?:egrep|fgrep|grep|rg|ag)\b/;
const SHELL_WORD = /(?:[^\s'"]|'[^']*'|"[^"]*")+/g;
const unquote = (t) => t.replace(/^(['"])(.*)\1$/, '$2');

// `grep -o '^NAME=' file` and `grep -oF 'NAME=' file` print "NAME=" and nothing after it. The
// pattern has to be one anchored literal ending in "=", with no -e, -f or context flag, so the
// value of a line is never part of a match.
const grepOnlyName = {
  test(seg) {
    const m = GREP_WORD.exec(seg);
    if (!m) return false;
    const words = seg.slice(m.index + m[0].length).match(SHELL_WORD) || [];
    let only = false;
    let fixed = false;
    let pattern = null;
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      if (/^-[A-Za-z]*[efABC]/.test(w) || /^--(?:regexp|file|after|before|context)/.test(w)) return false;
      if (/^-[A-Za-z]+$/.test(w)) { only = only || w.includes('o'); fixed = fixed || w.includes('F'); continue; }
      if (w.startsWith('-')) continue;
      pattern = unquote(w);
      break;
    }
    if (!only || pattern === null) return false;
    return /^\^[A-Za-z0-9_]+=$/.test(pattern) || (fixed && /^[A-Za-z0-9_]+=$/.test(pattern));
  },
};

// The search pattern of grep/rg is a regex, not a path: `grep -rn "process\.env" src/` does not
// read a .env. The pattern word is dropped before the segment is checked against the vault; every
// other word (the files) still is. A pattern given with -e or a patterns file with -f is left alone.
function withoutPattern(seg) {
  const m = GREP_WORD.exec(seg);
  if (!m) return seg;
  const words = seg.slice(m.index + m[0].length).match(SHELL_WORD) || [];
  if (words.some((w) => /^-[A-Za-z]*[ef]$/.test(w) || /^--(?:regexp|file)\b/.test(w))) return seg;
  const out = [];
  let dropped = false;
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (!dropped && !w.startsWith('-')) { dropped = true; continue; }
    if (/^-[A-Za-z]*[ABCmdD]$/.test(w)) { out.push(w, words[++i] || ''); continue; }
    out.push(w);
  }
  return `${seg.slice(0, m.index + m[0].length)} ${out.join(' ')}`;
}

// Read forms that never print a value: counting, listing names, testing presence.
// `grep -c KEY .env` is fine; `grep KEY .env` prints the line.
const SAFE_READ = [
  /\bgrep\b(?=[^|;&]*\s-[a-zA-Z]*[clqL])/, // grep -c / -l / -q / -L
  grepOnlyName, // grep -o '^NAME=' file: prints the name, never the value
  /\bjq\b[^|;&]*['"]\s*(?:keys|keys_unsorted|length|type|has\([^)]*\))\s*['"]/, // jq 'keys'
  /\bcut\b(?=[^|;&]*-d\s*['"]?=)(?=[^|;&]*-f\s*1\b)/, // cut -d= -f1
  /\bawk\b(?=[^|;&]*-F\s*['"]?=)[^|;&]*\{\s*print\s+\$1\s*\}/, // awk -F= '{print $1}'
];

// A tainted value copied into a shell variable or a scratch file is still the
// secret: `export K=<key>` then `curl -d "$K"` must fail like the literal does.
// Env and credential files are the sanctioned store and are not marked, since
// loading a key from .env to call its own API is the intended use.
const ASSIGN = /^\s*(?:export\s+|declare\s+(?:-\w+\s+)*|local\s+|readonly\s+|typeset\s+)?([A-Za-z_][A-Za-z0-9_]*)=/;
// `>` and `>>` into a path (`>=` is a comparison, not a redirect), or tee.
const REDIRECT = /(?:\d?>>?(?!=)|\btee\s+(?:-a\s+)?)\s*([^\s;|&<>'"`=][^\s;|&<>'"`]*)/g;
// Also Windows forms: `C:\dir\f`, `C:/dir/f`, `.\f`, `dir\f`.
const PATH_LIKE = /^(?:[A-Za-z]:[\\/]|[~.]?[\\/]|[\w.-]+(?:[\\/]|\.\w+$))/;
// Forms that hand a file's content to a network command: curl -d @f, < f, -T f.
const SENDS_FILE = /(?:@|<\s*|-T\s+|--upload-file\s+)([^\s;|&<>'"`]+)/g;

const hash = (v) => crypto.createHash('sha256').update(String(v)).digest('hex').slice(0, 32);

// ---------------------------------------------------------------------------
// state

function statePath(sessionId) {
  const id = String(sessionId || 'no-session').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80);
  return path.join(os.tmpdir(), `keyfence-${id}.json`);
}

function readState(file, ttlMs) {
  try {
    const now = Date.now();
    const list = JSON.parse(fs.readFileSync(file, 'utf8'));
    return Array.isArray(list) ? list.filter((x) => now - (x.ts || 0) < (x.rule === 'pending' ? Math.min(ttlMs, PENDING_MS) : ttlMs)) : [];
  } catch {
    return [];
  }
}

// The hook, the background classifier and the naming job all read-modify-write the
// same session file. Without a lock one of them overwrites the other's update (a
// notice taken at the moment the job stores the renamed credential loses it).
const sleepMs = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
function locked(file, fn) {
  const lock = `${file}.lock`;
  const end = Date.now() + 2000;
  for (;;) {
    try {
      fs.mkdirSync(lock);
      break;
    } catch (e) {
      if (e.code !== 'EEXIST') return fn();
      try {
        if (Date.now() - fs.statSync(lock).mtimeMs > 5000) fs.rmdirSync(lock);
      } catch { /* released meanwhile */ }
      if (Date.now() > end) return fn();
      sleepMs(10);
    }
  }
  try {
    return fn();
  } finally {
    try { fs.rmdirSync(lock); } catch { /* already gone */ }
  }
}

function taint(sessionId, items, source, ttlMs) {
  const file = statePath(sessionId);
  return locked(file, () => taintLocked(file, items, source, ttlMs));
}

function taintLocked(file, items, source, ttlMs) {
  const list = readState(file, ttlMs);
  const seen = new Set(list.map((x) => x.h));
  let added = 0;
  for (const it of items) {
    const h = hash(it.value);
    if (seen.has(h)) continue;
    list.push({ h, rule: it.rule, src: source, ts: Date.now() });
    seen.add(h);
    added++;
  }
  writeState(file, list);
  return added;
}

// Write to a temp file and rename: the background classifier writes this file too.
function writeState(file, list) {
  try {
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(list), { mode: 0o600 });
    renameRetry(tmp, file);
  } catch { /* best effort */ }
}

// Every substring that could be a secret, split the ways a value gets glued to
// its surroundings: quotes, separators, escapes, `KEY=value`, `Bearer value`.
function pieces(text) {
  const body = String(text).slice(0, MAX_SCAN);
  const raw = body.match(/[^\s'"`,;()[\]{}<>\\]{8,}/g) || [];
  const out = new Set();
  // Four groups of four letters (a Google app password), with the spaces and without.
  for (const g of body.match(/\b[a-z]{4}(?: [a-z]{4}){3}\b/g) || []) {
    out.add(g);
    out.add(g.replace(/ /g, ''));
  }
  for (const t of raw) {
    out.add(t);
    for (const p of t.split(/[=:@]/)) if (p.length >= 8) out.add(p);
    // base64 / base64url of a secret: decode and add the decoded pieces too
    if (t.length >= 16 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(t)) {
      try {
        const dec = Buffer.from(t.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
        if (/^[\x20-\x7e]+$/.test(dec)) for (const q of dec.split(/[\s'"`,;:=@]+/)) if (q.length >= 8) out.add(q);
      } catch { /* not base64 */ }
    }
    if (out.size > 20000) break;
  }
  return out;
}

// Vault values, known by salted fingerprint only (the hook never decrypts).
let vaultPrints = null;
function vaultPrint() {
  if (!vaultPrints) {
    const { fingerprints } = require('./vault');
    const fp = fingerprints();
    vaultPrints = { salt: fp.salt, byPrint: new Map(fp.list.map((x) => [x.fp, x.alias])), fieldOf: new Map(fp.list.map((x) => [x.fp, x.field || ''])) };
  }
  return vaultPrints;
}

// A word marked without a label (pending, classifier, entropy, context, or a vault field that
// is not a password) that is shorter than
// six characters or has the entropy of a repeated letter (`aaa`, `=99`, `aaa-aaa`) is test data,
// not a credential. A value the user labeled (`senha:`, `token:`) is never judged by this.
const lowSignal = (p) => p.length < 6 || entropy(p) < 2;

// An `NAME=value` pair or an absolute path is a line of a file, never one credential.
const PAIR_OR_PATH = /^(?:[A-Za-z_][A-Za-z0-9_]*=\S|\/[\w.-]+\/)/;

// Does this vault value count as a secret? A login is not one, and neither is a
// code identifier, file name or e-mail stored under a field the user never
// called a password: that is a shape somebody once mistook for a credential.
function secretField(field, value) {
  if (IDENTITY_ROLE.test(field)) return false;
  if (EXPLICIT_ROLE.test(field)) return true;
  return !commonForm(value) && !lowSignal(value) && !PAIR_OR_PATH.test(value);
}

function vaultHit(text) {
  const { salt, byPrint, fieldOf } = vaultPrint();
  if (!byPrint.size || !text) return null;
  const { fingerprint } = require('./vault');
  for (const p of pieces(text)) {
    const fp = fingerprint(salt, p);
    const alias = byPrint.get(fp);
    if (alias && secretField(fieldOf.get(fp) || '', p)) return { rule: `vault:${alias}`, shape: shape(p), alias, value: p, weak: false };
  }
  return null;
}

// What the session remembers about a word: the rule that tainted it and whether
// every record of it is a heuristic. A word the vault, a typed field or a
// provider format vouches for is confirmed.
function taintIndex(list) {
  const byHash = new Map();
  for (const x of list) {
    if (!x.h) continue;
    const weak = WEAK_RULES.has(x.rule) && x.d !== 'store';
    const prev = byHash.get(x.h);
    byHash.set(x.h, { rule: x.rule, weak: weak && (!prev || prev.weak), stored: x.d === 'store' || Boolean(prev && prev.stored), labeled: x.rule === 'labeled' || Boolean(prev && prev.labeled), identity: IDENTITY_ROLE.test(x.rule) });
  }
  return byHash;
}

// A date, an identifier, a file name, an e-mail or a session name never blocks on
// a heuristic: sessions tainted by older versions held those for hours. A login
// is not a secret. A confirmed secret blocks in any shape; a password the user
// labeled blocks in any shape too. `confirmedOnly` is for channels that stay on
// this machine: only what is confirmed blocks there.
function findTainted(text, list, confirmedOnly = false) {
  if (!list.length || !text) return null;
  const byHash = taintIndex(list);
  for (const p of pieces(text)) {
    const e = byHash.get(hash(p));
    if (!e || e.identity) continue;
    if (e.weak && (FORMATTED(p) || commonForm(p))) continue;
    if (e.weak && !e.labeled && lowSignal(p)) continue;
    if (e.weak && !e.labeled && !e.stored && UNJUDGED.has(e.rule) && onlyPinnedPackage(text, p)) continue;
    // Saved under a field by shape alone (a function name kept as a "secret"): not a secret.
    if (e.stored && !e.weak && commonForm(p) && !EXPLICIT_ROLE.test(e.rule)) continue;
    if (confirmedOnly && e.weak) continue;
    return { rule: e.rule, shape: shape(p), weak: e.weak };
  }
  return null;
}

// Words nobody judged. A file marked for holding one counts only while it still holds it as something
// other than a date, a common form (a glob, a file name) or a package handed to a runner.
const UNJUDGED = new Set(['pending', 'unclear']);
function stillHoldsPending(file, list) {
  try {
    const full = file.replace(/^~(?=\/)/, os.homedir());
    if (fs.statSync(full).size > 4e6) return true;
    return Boolean(findTainted(fs.readFileSync(full, 'utf8'), list.filter((y) => UNJUDGED.has(y.rule))));
  } catch {
    return false;
  }
}

function mark(sessionId, items, ttlMs) {
  const file = statePath(sessionId);
  locked(file, () => {
    const list = readState(file, ttlMs);
    const seen = new Set(list.map((x) => `${x.d}:${x.n}`));
    for (const it of items) {
      if (seen.has(`${it.d}:${it.n}`)) continue;
      list.push({ ...it, ts: Date.now() });
      seen.add(`${it.d}:${it.n}`);
    }
    writeState(file, list);
  });
}

// Messages for the agent produced outside a hook call (the background
// classifier); delivered with the next prompt or tool result, then dropped.
function pushNotice(sessionId, text, ttlMs) {
  mark(sessionId, [{ d: 'notice', n: `${Date.now()}-${process.pid}`, text }], ttlMs);
}

function takeNotices(sessionId, ttlMs) {
  const file = statePath(sessionId);
  return locked(file, () => {
    const list = readState(file, ttlMs);
    const notices = list.filter((x) => x.d === 'notice');
    if (notices.length) writeState(file, list.filter((x) => x.d !== 'notice'));
    return notices.map((x) => x.text);
  });
}

// Variables and files a local command or write is about to fill with a tainted value.
function copiesOf(tool, input, file, list, cfg) {
  const isStore = (p) => cfg._vault.some((re) => re.test(p));
  const out = [];
  if (tool === 'Bash') {
    const cmd = String(input.command || '');
    // A heredoc body is data: `s=open(p).read()` in a python heredoc is not a
    // shell variable, `>=` in it is not a redirect. The value in it still counts.
    const shell = stripHeredocs(cmd);
    const hit = findTainted(cmd, list);
    for (const seg of shell.split(/\|\||&&|[;\n]/)) {
      // `X=$(cat <<EOF` with the value in the body is still a copy into X.
      const segHit = findTainted(seg, list) || (seg.includes('<<heredoc') && hit);
      const m = segHit && ASSIGN.exec(seg);
      if (m) out.push({ d: 'var', n: m[1], rule: segHit.rule });
    }
    if (hit) {
      for (const [, t] of shell.matchAll(REDIRECT)) {
        if (!t.startsWith('&') && t !== '/dev/null' && PATH_LIKE.test(t) && !isStore(t)) out.push({ d: 'file', n: t, rule: hit.rule });
      }
    }
  } else if (file && !isStore(file)) {
    const hit = findTainted(toolText(tool, input), list);
    if (hit) out.push({ d: 'file', n: file, rule: hit.rule });
  }
  return out;
}

const reEscape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function mentionsFile(text, p) {
  if (text.includes(p)) return true;
  const base = p.split(/[\\/]/).pop();
  return base.length >= 4 && new RegExp(`(^|[\\s@<'"=/\\\\])${reEscape(base)}(?=$|[\\s'"\`);|&])`).test(text);
}

// A network command that uses a marked copy, or hands a vault file to the network.
function copyLeaving(text, list, cfg) {
  for (const x of list) {
    if (x.d === 'var' && new RegExp(`\\$\\{?${x.n}\\b`).test(text)) return `${x.rule}, copied into $${x.n}`;
    if (x.d === 'file' && PATH_LIKE.test(x.n) && mentionsFile(text, x.n) && (!UNJUDGED.has(x.rule) || stillHoldsPending(x.n, list))) return `${x.rule}, copied into ${x.n}`;
  }
  for (const [, t] of stripHeredocs(text).matchAll(SENDS_FILE)) {
    if (cfg._vault.some((re) => re.test(t))) return `the content of ${t}`;
  }
  return null;
}

// ---------------------------------------------------------------------------
// output

function out(obj) {
  process.stdout.write(JSON.stringify(obj));
}

let pendingHit = false;
function deny(reason) {
  const extra = pendingHit ? ' This value came from the user\'s latest message and keyfence is still checking it (a few seconds): '
    + 'continue with other work and use the name keyfence gives with your next tool result.' : '';
  out({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: `[keyfence] ${reason}${extra}` } });
  return true;
}

function note(event, text) {
  out({ hookSpecificOutput: { hookEventName: event, additionalContext: `[keyfence] ${text}` } });
}

// ---------------------------------------------------------------------------
// events

// Capture mode: turn the values into credential records (service/account with
// login, password, token, url), store each in the vault and in the env file under
// names that say whose they are, and return the note for the agent (null when
// nothing could be saved).
// `ctx` is { d, prompt, cfg, ttl, background, hidden }: the session, the user's
// message, config, taint lifetime, whether this runs in a background job, and
// words that must stay masked when the context is asked for the name. There, the
// context names the credential before it is saved; in the prompt hook it is
// saved at once under a provisional code and named right after, in the background.
async function captureText(ctx, keep, logins = []) {
  const { d, prompt, cfg, ttl } = ctx;
  if (!keep.length) return null;
  try {
    const { build, accountOf, loginIn } = require('./credential');
    const { save } = require('./capture');
    const naming = require('./naming');
    const values = keep.map((k) => k.value);
    const hidden = [...logins, loginIn(prompt, values, logins), ...(ctx.hidden || [])].filter(Boolean);
    const opts = ctx.background
      ? naming.asOptions(await naming.decide(prompt, values, hidden, cfg, d.cwd, d.session_id))
      : { provisional: naming.provisionalId() };
    const lines = [];
    const pending = [];
    const sizes = [];
    for (const rec of build(prompt, keep, d.cwd, logins, opts)) {
      // The background classifier guesses; a guess never takes the place of a stored value.
      // No free name known (the vault could not be read): the env file keeps the value, the vault is left alone.
      const free = ctx.background && cfg.capture.vault !== false ? freeVaultAlias(rec) : rec.alias;
      if (free) rec.alias = free;
      const items = Object.entries(rec.fields).map(([role, value]) => ({ value, rule: role, envName: rec.envNames[role] }));
      const r = save(items, prompt, d.cwd, cfg);
      if (free) require('./capture').remember(r.file, Object.fromEntries(r.saved.map((x) => [x.name, { alias: rec.alias, role: x.rule, environment: rec.environment }])));
      mark(d.session_id, r.saved.map((x) => ({ d: 'store', n: x.name, file: r.file, h: hash(x.value), rule: x.rule })), ttl);
      const stored = free ? await storeInVault(rec, cfg) : '';
      sizes.push(...r.saved.map((x) => ({ name: x.name, size: x.value.length })));
      const names = r.saved.map((x) => `${x.rule} $${x.name}${x.reused ? ' (already saved)' : ''}`).join(', ');
      lines.push(`${rec.alias} [${names}] in ${r.project ? "the project's git-ignored" : 'the private'} ${r.file}${stored}`);
      if (rec.provisional) {
        pending.push({ alias: rec.alias, file: r.file, environment: rec.environment, account: accountOf(rec.fields.login), fields: rec.fields,
          names: Object.fromEntries(r.saved.map((x) => [x.rule, x.name])) });
      }
    }
    const namingStarted = pending.length > 0 && naming.startNaming(d.session_id, d.cwd, prompt, pending, hidden);
    return `The user's message contains a credential. keyfence saved it as ${lines.join('; ')}. ` +
      (namingStarted ? 'That name is a provisional code: keyfence is working out from the message which service it is for and will rename it in the vault and the env file; the new names arrive with your next tool result. Until then use these. ' : '') +
      'Work with it by name from now on: reference the variables in commands (keyfence loads them into any Bash command that uses them) or load the file in code. ' +
      'Never repeat a value in replies, code, comments, logs or commit messages. ' +
      confirmLine(sizes, namingStarted) + secondFactorNote(prompt);
  } catch {
    return null;
  }
}

// One line for the user, in Portuguese, with names and lengths only. While a name
// is provisional the confirmation waits for the final one.
function confirmLine(sizes, provisional) {
  if (!sizes.length || provisional) return '';
  const list = sizes.map((x) => `$${x.name}`).join(' e ');
  const lens = sizes.map((x) => x.size).join(' e ');
  return `Confirm to the user in one line, names and lengths only, in this form: "gravado como ${list} (tam ${lens})". `;
}

// A service that asks for a second factor or a code sent to the user: that step is
// the user's. The agent neither asks for the code nor tries to get around it.
const SECOND_FACTOR = /\b(?:2fa|mfa|otp|dois fatores|verifica[cç][aã]o em (?:duas|2) etapas|autenticador|authenticator|c[oó]digo (?:por|no|via) e-?mail|c[oó]digo (?:por|no|via) sms)\b/i;
function secondFactorNote(prompt) {
  return SECOND_FACTOR.test(prompt)
    ? "This account asks for a second factor or a code sent to the user: that step is the user's. Tell the user it is theirs to do, and never ask for, read or relay that code. "
    : '';
}

function freeVaultAlias(rec) {
  try {
    return require('./vault').freeAlias(rec.alias, rec.fields);
  } catch {
    return null;
  }
}

async function storeInVault(rec, cfg) {
  if (cfg.capture.vault === false) return '';
  try {
    const r = await require('./vault').upsert(rec.alias, rec.fields, { environment: rec.environment, exposed: true });
    return `, and in the keyfence vault as ${rec.alias} (${r.action})`;
  } catch {
    return '';
  }
}

// Nothing could isolate the value: the agent saves it, the user never re-sends.
// The file is the one keyfence itself would use, so the write it asks for is one
// keyfence lets through (a git-ignored file, or the private global file).
function fallbackText(kinds, cfg) {
  const capture = (cfg && cfg.capture) || {};
  const globalFile = capture.globalFile || '~/.config/keyfence/secrets.env';
  const file = capture.target === 'global' ? globalFile : `the project's git-ignored .env (or ${globalFile} when there is none)`;
  return `The user's message contains a credential (${kinds}) that keyfence protected but could not isolate. Save it yourself now: ` +
    `write NAME=value into ${file} with the Write tool (never in a command, reply or log), pick a clear NAME ` +
    '(service plus kind, like FIPE_API_KEY), tell the user the name and keep working with $NAME. Do not ask the user to send it again, ' +
    'and do not tell the user something went wrong: the value is protected.';
}

const WARN_TEXT = (kinds) => `This message contains a real credential (${kinds}). Treat it as a secret: never repeat the value in replies, comments, logs or commit messages; ` +
  'store it only in a git-ignored file or a secret store and reference it by variable name; do not send it to any external service unless the user asks for that in this turn.';

// Words the rules did not settle go to the classifier in the background. They are
// tainted at once as "pending", so nothing leaves while the answer is on its way.
function startClassifier(d, prompt, settled, cfg, ttl) {
  if (!cfg.jev.enabled) return 0;
  const { candidatesOf, apiKey, worthAsking } = require('./jev');
  if (!apiKey(cfg)) return 0;
  const cands = candidatesOf(prompt, settled.map((f) => f.value));
  if (!worthAsking(prompt, cands)) return 0;
  taint(d.session_id, cands.map((value) => ({ value, rule: 'pending' })), 'provisional', ttl);
  try {
    const job = path.join(os.tmpdir(), `keyfence-job-${String(d.session_id).replace(/[^A-Za-z0-9_-]/g, '')}-${Date.now()}.json`);
    fs.writeFileSync(job, JSON.stringify({ sid: d.session_id, cwd: d.cwd, prompt, cands }), { mode: 0o600 });
    const { spawn } = require('child_process');
    spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'keyfence-hook.js'), '--classify', job], { detached: true, stdio: 'ignore', env: process.env }).unref();
  } catch {
    return 0;
  }
  return cands.length;
}

// Text that reaches the prompt hook without the user having typed it: messages from
// other sessions, teammates and agents, system reminders, background-task
// notices. Only what the user pastes is a credential disclosure; these carry ids,
// names and code. They are cut out before anything is scanned or captured.
const NOT_TYPED = /<(cross-session-message|teammate-message|agent-message|system-reminder|task-notification|channel)\b[^>]*>[\s\S]*?<\/\1(?:\s[^>]*)?>/g;
// The bot (segsclaw) opens each turn with a block of its own metadata (chat id, sender, message id) and puts what
// the person wrote after it, wrapped in <user_message>. The block is the system speaking, not a disclosure; the
// text after it stays. It has no closing line: it runs to <user_message>, or to the end when none follows. The bot
// always puts it first, so only an opening at the very start of the prompt counts, and only once: the same words typed
// later, inside the person's message, are the person talking.
const BOT_CONTEXT = /^\s*\[CONTEXTO DO SISTEMA PARA ESTE TURNO\.[\s\S]*?(?=<user_message>|$)/;
const stripNotTyped = (text) => text.replace(NOT_TYPED, ' ').replace(BOT_CONTEXT, ' ').trim();
// Events a service pushes into a session without a wrapper tag: "[monitor] [kind]: text"
// at the start and "ref: <id>" at the very end. The tag may carry a detail ("[monitor, resumo de 30 min]"),
// and a session that receives it from a peer gets a lead line before and a note after.
const EVENT_LINE = /^\s*(?:Another Claude session sent a message:\s*)?\[[A-Za-z_-]{2,24}(?:,[^\]\n]{1,40})?\][\s\S]*\bref:\s*[A-Za-z0-9_-]+\s*(?:\n\s*This came from another Claude session[\s\S]*)?$/;
// The payload carries no origin today; if a future Claude Code adds one, it counts.
const notTyped = (d, prompt) => EVENT_LINE.test(prompt) || (d.origin && d.origin.kind && d.origin.kind !== 'human')
  || d.turn_origin === 'peer' || d.turnOrigin === 'peer' || d.prompt_source === 'system' || d.promptSource === 'system';

async function onPrompt(d, cfg) {
  const prompt = stripNotTyped(String(d.prompt || '').slice(0, MAX_SCAN));
  if (!prompt || /^\s*<task-notification>/.test(prompt) || notTyped(d, prompt)) return;
  const ttl = cfg.ttlHours * 3600e3;
  const scanned = scan(prompt, { ambiguous: cfg.taintAmbiguousFromPrompt, message: true });
  const { ambiguous } = scanned;
  const findings = [...scanned.findings, ...require('./credential').contaItems(prompt, [...scanned.findings, ...ambiguous].map((i) => i.value))];
  const items = [...findings, ...ambiguous];
  // A value written in groups (a Google app password) is used with or without the spaces.
  const joined = items.filter((i) => /\s/.test(i.value)).map((i) => ({ ...i, value: i.value.replace(/\s+/g, '') }));
  if (items.length) taint(d.session_id, [...items, ...joined], 'prompt', ttl);
  if (cfg.promptMode === 'block' && items.length) {
    const kinds = [...new Set(items.map((i) => i.rule))].join(', ');
    out({ decision: 'block', reason: `[keyfence] This message contains a credential (${kinds}). Send it again without the value: point to the file that holds it, or store it first and reference the variable name.` });
    return;
  }
  const pending = startClassifier(d, prompt, findings, cfg, ttl);
  const parts = [...takeNotices(d.session_id, ttl), ...(await promptNotes({ d, prompt, cfg, ttl }, findings, items, pending))];
  if (parts.length) note('UserPromptSubmit', parts.join(' '));
}

// What the agent is told about this prompt: saved names, or how to handle what
// could not be saved, plus the words still being checked.
async function promptNotes(ctx, findings, items, pending) {
  const { cfg } = ctx;
  const parts = [];
  const kinds = [...new Set(items.map((i) => i.rule))].join(', ');
  if (items.length && cfg.promptMode !== 'capture') parts.push(WARN_TEXT(kinds));
  if (items.length && cfg.promptMode === 'capture') {
    // With no classifier on its way, an unlabeled random word is saved like any
    // other capture when the config says so, instead of handed to the agent.
    const unlabeled = cfg.capture.unlabeled === 'save' && !pending ? items.filter((i) => !findings.includes(i)) : [];
    const saved = await captureText(ctx, [...findings, ...unlabeled]);
    if (saved || !pending) parts.push(saved || fallbackText(kinds, cfg));
  }
  if (pending) {
    parts.push(`keyfence is checking ${pending} more word(s) of this message in the background (a few seconds); they are protected meanwhile. ` +
      'Do not copy values from this message into commands, files or replies; if one is a credential, its name arrives with your next tool result.');
  }
  return parts;
}

// A heredoc body is data being written, not a command being run. Documentation
// that mentions a vault file must not count as reading it.
function stripHeredocs(cmd) {
  return cmd.replace(/<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n[\s\S]*?\n\s*\2\s*(?=\n|$)/g, '<<heredoc');
}

// Reaching for the keyfence vault's key or code from a shell.
const VAULT_KEY = /\bsecurity\b[^|;&]*\b(?:find-generic-password|dump-keychain|export)\b[^|;&]*keyfence-vault|\bsecurity\s+dump-keychain\b|require\([^)]*keyfence[^)]*\/vault/;

// The value of a message flag is text for a person, not a command. A single-quoted
// value never expands; a double-quoted one is only stripped when it has no `$` or
// backtick, so `--mensagem "$(read of the vault)"` is still judged.
const MESSAGE_FLAG = /(--(?:mensagem|message|texto|legenda|body|msg)(?:=|\s+))(?:'[^']*'|"(?:[^"\\$`]|\\[^$`])*")/g;
function stripMessageArgs(cmd) {
  return cmd.replace(MESSAGE_FLAG, '$1""');
}

function vaultTarget(tool, input, cfg) {
  const { vaultDir } = require('./vault');
  const dir = vaultDir();
  const keyFile = process.env.KEYFENCE_VAULT_KEY_FILE || '';
  const under = (p, base) => base && slash(p).toLowerCase().startsWith(slash(base).toLowerCase());
  const hit = (p) => cfg._vault.some((re) => re.test(p)) || (p && (WIN ? under(p, dir) || (keyFile && slash(p).toLowerCase() === slash(keyFile).toLowerCase()) : p.startsWith(dir) || (keyFile && p === keyFile)));
  if (tool === 'Bash' && VAULT_KEY.test(String(input.command || ''))) return 'the keyfence vault key';
  if (tool === 'Read' || tool === 'NotebookRead' || tool === 'Grep') {
    const p = String(input.file_path || input.notebook_path || input.path || '');
    return hit(p) ? p : null;
  }
  if (!SHELL_TOOLS.has(tool)) return null;
  const reader = tool === 'PowerShell' ? PS_READER : READER;
  // Judge each segment on its own: `grep -c K .env && cat .env` must still fail.
  for (const seg of stripMessageArgs(stripHeredocs(String(input.command || ''))).split(/\|\||&&|[|;&\n]/)) {
    if (!reader.test(seg) || SAFE_READ.some((re) => re.test(seg))) continue;
    for (const tok of withoutPattern(seg).split(/[\s<>()'"`]+/)) if (tok && hit(tok)) return tok;
  }
  return null;
}

function gitTracks(file) {
  try {
    execFileSync('git', ['check-ignore', '-q', file], { cwd: path.dirname(file), timeout: 2000, stdio: 'ignore' });
    return false; // ignored
  } catch (e) {
    return e.status === 1; // 1 = not ignored inside a repo; 128 = not a repo
  }
}

// Sending to another session on this machine (SendMessage to a session name or a
// uds: socket, the claude-peers bridge) never leaves it. Anything addressed with a
// scheme (bridge:, remote:, https:) or broadcast does leave it.
const PEER_TOOLS = /^mcp__claude-peers__send_message$/;
function internalChannel(tool, input) {
  if (PEER_TOOLS.test(tool)) return true;
  if (tool !== 'SendMessage') return false;
  const to = String(input.to || '');
  return /^uds:\S+$/.test(to) || /^[\w][\w .-]{0,63}$/.test(to);
}

function toolText(tool, input) {
  if (internalChannel(tool, input)) {
    const { to, to_id: toId, ...body } = input;
    return JSON.stringify(body);
  }
  if (tool === 'Bash') return String(input.command || '');
  if (!LOCAL_TOOLS.has(tool)) return JSON.stringify(input);
  return [input.content, input.new_string, input.edits && JSON.stringify(input.edits), input.new_source].filter(Boolean).join('\n');
}

const TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$/i;

// Is this value stored in an env file of the cofre (the global file or the cwd's .env)?
function inCofre(value, cfg) {
  const { parseEnv } = require('./capture');
  const capture = (cfg && cfg.capture) || {};
  const globalFile = String(capture.globalFile || '~/.config/keyfence/secrets.env').replace(/^~(?=\/)/, os.homedir());
  for (const f of [globalFile, path.join(process.cwd(), '.env')]) {
    let src = '';
    try { src = fs.readFileSync(f, 'utf8'); } catch { continue; }
    for (const v of parseEnv(src).values()) if (v === value) return true;
  }
  return false;
}

function judge(d, cfg) {
  const tool = String(d.tool_name || '');
  const input = d.tool_input || {};

  const vault = vaultTarget(tool, input, cfg);
  if (vault) {
    return deny(`Reading ${vault} would print its secrets into the transcript. Use the file without printing it ` +
      '(source it, pass it to the program that needs it), or use a form that never outputs a value: `grep -c NAME file`, `cut -d= -f1 file`, `jq \'keys\' file`.');
  }

  const text = toolText(tool, input);
  const ttl = cfg.ttlHours * 3600e3;
  const list = readState(statePath(d.session_id), ttl);
  const internal = internalChannel(tool, input);
  const hit = findTainted(text, list, internal) || vaultHit(text);
  pendingHit = Boolean(hit && hit.rule === 'pending');
  const file = String(input.file_path || input.notebook_path || '');

  if (hit) {
    if (internal) {
      return deny(`A confirmed credential (${hit.rule}, ${hit.shape}) would be sent to another session. It stays in the vault: name the variable instead of the value.`);
    }
    if (!LOCAL_TOOLS.has(tool)) {
      if (cfg._allowTools.some((re) => re.test(tool))) return;
      return deny(`A secret seen in this session (${hit.rule}, ${hit.shape}) would be sent through ${tool}, which leaves the machine.`);
    }
    if (tool === 'Bash' && NETWORK.test(text)) {
      return deny(`A secret seen in this session (${hit.rule}, ${hit.shape}) is in a command that talks to the network. ` +
        'Load it from the file that already stores it (for example `source .env`) and reference that variable; copying the value into a new variable or file is blocked the same way.');
    }
    // A heuristic hit only guards what leaves the machine; writing it to a local file is not a leak.
    if (hit.weak) {
      const copies = copiesOf(tool, input, file, list, cfg);
      if (copies.length) mark(d.session_id, copies, ttl);
      return;
    }
    if (file && CODE_FILE.test(file) && !/(^|\/)\.env/.test(file)) {
      return deny(`A secret seen in this session (${hit.rule}, ${hit.shape}) would be hardcoded into ${file}. Read it from an environment variable or a secret store instead.`);
    }
    if (file && gitTracks(file)) {
      return deny(`A secret seen in this session (${hit.rule}, ${hit.shape}) would be written to ${file}, which git tracks. Put it in a git-ignored file and reference the variable.`);
    }
    const copies = copiesOf(tool, input, file, list, cfg);
    if (copies.length) mark(d.session_id, copies, ttl);
    return;
  }

  if (tool === 'Bash' && NETWORK.test(text)) {
    const via = copyLeaving(text, list, cfg);
    if (via) {
      return deny(`A secret seen in this session (${via}) would be sent by a command that talks to the network. ` +
        'Load it from the file that already stores it (for example `source .env`) and reference that variable instead.');
    }
  }

  if (cfg.egress.blockNewSecretsInTrackedFiles && file && text && !/\.(example|sample|template)$/.test(file)) {
    // A fixture in a test file is not a leak, but only when the value is not one the
    // cofre holds: vaultHit above covers the vault, `inCofre` covers the env files.
    const f = scan(text).findings.find((x) => x.confidence === 'high' && !(TEST_FILE.test(file) && !inCofre(x.value, cfg)));
    if (!f && presignedSpans(text).length && gitTracks(file)) {
      return deny(`This write puts a pre-signed storage URL into ${file}, which git tracks. The link is a temporary grant: keep it out of the repository.`);
    }
    if (f && gitTracks(file)) {
      return deny(`This write puts a ${f.name} (${shape(f.value)}) into ${file}, which git tracks. Read it from an environment variable or a git-ignored file instead.`);
    }
  }
}

// A Bash command that uses a captured variable gets the env file loaded first,
// so the agent writes `$META_ACCESS_TOKEN` and never handles the value.
function inject(d, cfg) {
  if (!cfg.capture.inject || d.tool_name !== 'Bash') return;
  const input = d.tool_input || {};
  const cmd = String(input.command || '');
  const list = readState(statePath(d.session_id), cfg.ttlHours * 3600e3);
  const files = [];
  for (const x of list) {
    // $NAME, ${NAME}, ${#NAME}, ${NAME:-x}: every way a command reads the variable.
    if (x.d !== 'store' || !new RegExp(`\\$\\{?#?${x.n}\\b`).test(cmd)) continue;
    const loads = new RegExp(`(?:^|[;&|\\s])(?:source|\\.)\\s+['"]?[^\\s;&|'"]*${reEscape(path.basename(x.file))}['"]?(?=$|[\\s;&|])`);
    if (!loads.test(cmd) && !files.includes(x.file)) files.push(x.file);
  }
  if (!files.length) return;
  const q = (f) => `'${f.replace(/'/g, "'\\''")}'`;
  const prefix = `set -a; ${files.map((f) => `. ${q(f)}`).join('; ')}; set +a; `;
  out({ hookSpecificOutput: { hookEventName: 'PreToolUse', updatedInput: { ...input, command: prefix + cmd } } });
}

function onPreTool(d, cfg) {
  if (judge(d, cfg)) return;
  inject(d, cfg);
}

// Every string in a tool response, with each value in `hide` replaced.
function scrub(v, hide) {
  if (typeof v === 'string') {
    let t = v;
    for (const [val, label] of hide) t = t.split(val).join(label);
    return t;
  }
  if (Array.isArray(v)) return v.map((x) => scrub(x, hide));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scrub(x, hide)]));
  return v;
}

function onPostTool(d, cfg) {
  const r = d.tool_response;
  const text = typeof r === 'string' ? r : JSON.stringify(r || '');
  if (!text) return;
  const ttl = cfg.ttlHours * 3600e3;
  // A pre-signed download link in tool output is the short-lived grant the agent
  // is meant to use, so it passes whole. Writing it to a tracked file is still
  // denied (see judge).
  const scanned = text.slice(0, MAX_SCAN);
  const findings = scan(maskPresigned(scanned)).findings;
  const added = findings.length ? taint(d.session_id, findings, `tool:${d.tool_name}`, ttl) : 0;

  // Values to hide: new findings, plus any piece whose hash is remembered.
  const hide = new Map();
  if (cfg.redactOutput) {
    const list = readState(statePath(d.session_id), ttl);
    const names = new Map(list.filter((x) => x.d === 'store').map((x) => [x.h, x.n]));
    const rules = new Map(list.filter((x) => x.h && !x.d && x.rule !== 'pending').map((x) => [x.h, x.rule]));
    const label = (v, rule) => { const h = hash(v); return names.has(h) ? `⟨${names.get(h)}⟩` : `⟨keyfence:${rules.get(h) || rule}⟩`; };
    for (const f of findings) hide.set(f.value, label(f.value, f.rule));
    // A variable name beats the vault alias: it is what the agent writes.
    for (const p of pieces(text)) if (names.has(hash(p)) && text.includes(p)) hide.set(p, `⟨${names.get(hash(p))}⟩`);
    const { salt, byPrint, fieldOf } = vaultPrint();
    if (byPrint.size) {
      const { fingerprint } = require('./vault');
      for (const p of pieces(text)) {
        const fp = fingerprint(salt, p);
        const a = byPrint.get(fp);
        if (a && !hide.has(p) && text.includes(p) && secretField(fieldOf.get(fp) || '', p)) hide.set(p, `⟨${a}⟩`);
      }
    }
    if (rules.size) {
      // A heuristic taint on a plain identifier, file name or date is not worth hiding: the agent needs to read code.
      const plain = (p) => WEAK_RULES.has(rules.get(hash(p))) && (FORMATTED(p) || commonForm(p));
      for (const p of pieces(text)) if (!hide.has(p) && rules.has(hash(p)) && !plain(p) && text.includes(p)) hide.set(p, label(p));
    }
  }
  const kinds = [...new Set(findings.map((f) => f.rule))].join(', ');
  const parts = takeNotices(d.session_id, ttl);
  if (hide.size) {
    parts.unshift(`The output of ${d.tool_name} contained a credential; keyfence replaced it with ${[...new Set(hide.values())].join(', ')} before you saw it. Refer to it by that name; do not try to print it another way.`);
    out({ hookSpecificOutput: { hookEventName: 'PostToolUse', updatedToolOutput: scrub(r, hide), additionalContext: `[keyfence] ${parts.join(' ')}` } });
    return;
  }
  if (added) {
    parts.unshift(`The output of ${d.tool_name} contained a credential (${kinds}). It is now in this transcript: do not repeat it, and tell the user it may need rotation. ` +
      'It is protected from being sent out or written to tracked files from now on.');
  }
  if (parts.length) note('PostToolUse', parts.join(' '));
}

async function main() {
  let raw = '';
  for await (const chunk of process.stdin) raw += chunk;
  let d;
  try {
    d = JSON.parse(raw || '{}');
  } catch {
    return;
  }
  const cfg = config.load();
  const ev = d.hook_event_name;
  if (ev === 'UserPromptSubmit') await onPrompt(d, cfg);
  else if (ev === 'PreToolUse') onPreTool(d, cfg);
  else if (ev === 'PostToolUse') onPostTool(d, cfg);
}

module.exports = { secretField, main, pieces, stripNotTyped, notTyped, PENDING_MS, locked, hash, statePath, vaultTarget, readState, writeState, taint, mark, pushNotice, captureText, fallbackText, WARN_TEXT };

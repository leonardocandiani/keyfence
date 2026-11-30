'use strict';
// Optional classifier (TypeSafe jev) for prompts the rules cannot decide.
//
// Privacy contract, enforced here and covered by tests: the request NEVER
// contains a candidate value. Every word that could be a secret (mixed letters
// and digits, or long random-looking) is replaced by its shape before the text
// leaves the machine. The classifier judges intent from the words around it:
// "a senha do banco é aaaaaa999" is a password disclosure whatever the value is.

const fs = require('fs');
const os = require('os');
const { shape, entropy, edgeOf, LETTERS_ONLY_MIN } = require('./detect');
const { FORMATTED, commonForm, onlyPinnedPackage, PUBLIC_KEY_LINE } = require('./forms');

function apiKey(cfg) {
  if (process.env[cfg.jev.apiKeyEnv]) return process.env[cfg.jev.apiKeyEnv];
  if (!cfg.jev.apiKeyFile) return null;
  try {
    return fs.readFileSync(cfg.jev.apiKeyFile.replace(/^~(?=\/)/, os.homedir()), 'utf8').trim() || null;
  } catch {
    return null;
  }
}

// Design tokens and code identifiers: `--color-primary-500`, `max-width`, `primary-500`.
// Labels (`senha:`), emails and URLs are context, not the secret itself.
const looksLikeIdentifier = (w) => w.startsWith('--') || /^[a-z]+(?:[-_.](?:[a-z]+|[0-9]+))+$/.test(w)
  || /[:=]$/.test(w) || /^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/.test(w) || w.startsWith('http://') || w.startsWith('https://')
  || w.startsWith('/') || w.startsWith('~/');

// A word is a candidate if it could plausibly be a credential.
function isCandidate(w) {
  if (w.length < 6 || w.length > 256 || looksLikeIdentifier(w) || commonForm(w)) return false;
  // Accented letters are letters: "proteção" is a word, not a password.
  const letters = /\p{L}/u.test(w);
  const digits = /[0-9]/.test(w);
  const symbols = /[^\p{L}\p{N}]/u.test(w);
  if (digits && (letters || symbols)) return true;
  return (letters && symbols && w.length >= 8) || entropy(w) >= 3.5;
}

function mask(text) {
  const candidates = [];
  const masked = text.replace(/[^\s"'`,;()[\]{}<>]+/g, (w) => {
    if (!isCandidate(w)) return w;
    candidates.push(w);
    return `⟨${shape(w)}⟩`;
  });
  return { masked, candidates };
}

// Cheap gate: only call the classifier when the prompt even talks about access.
const CUE = /\b(senha|password|passwd|pass|token|key|chave|secret|segredo|login|acesso|access|credential|credencial|pin|api|auth|bearer|contraseña|clave)\b/i;

async function classify(text, cfg) {
  const key = apiKey(cfg);
  if (!cfg.jev.enabled || !key || !CUE.test(text)) return null;
  const { masked, candidates } = mask(text.slice(0, 4000));
  if (!candidates.length) return null;

  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), cfg.jev.timeoutMs);
  try {
    const res = await fetch(cfg.jev.endpoint, {
      method: 'POST',
      signal: ctl.signal,
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: cfg.jev.model,
        state: { message: masked, note: 'Values between ⟨ ⟩ were replaced by their shape: a=lowercase, A=uppercase, 9=digit.' },
        questions: {
          shares_secret: {
            type: 'noul',
            instructions: 'Does `message` disclose a password, API key, token or other credential through one of the ⟨masked⟩ values?',
          },
        },
      }),
    });
    if (!res.ok) return null;
    const j = await res.json();
    const p = j && j.answers && j.answers.shares_secret && j.answers.shares_secret.noul;
    if (typeof p !== 'number') return null;
    return { probability: p, isSecret: p >= cfg.jev.threshold, candidates };
  } catch {
    return null; // timeout or network: fail open, rules already ran
  } finally {
    clearTimeout(timer);
  }
}

// --- per-word judgement ------------------------------------------------------
// The rules decide what they recognize; everything else that could be a
// credential goes to the classifier one word at a time, masked, so it answers
// "which word" and not only "is there one". Emails are candidates here: an email
// can be the password, but only a label says so (`senha: x`, caught by the
// rules): by shape an e-mail, a file name or an identifier is never asked about.
// Only what is wholly a label, a flag, a URL, a path, a version or a file name:
// a password may start with `/` or end with `=` like base64. A path starts with
// ~/ ./ ../ or has two segments; one lowercase segment is a URL path (/cpanel).
const NOT_A_VALUE = (w) => /^--[a-z][a-z0-9-]*(?:=[\w.,:/-]*)?$/.test(w) || /^\p{L}[\p{L}_-]*[:=]$/u.test(w) || /^https?:\/\//.test(w)
  || /^(?:(?:~|\.{1,2})\/[\w@+.-]*|\/[\w@+.-]+\/[\w@+.-]+)(?:\/[\w@+.-]+)*\/?$/.test(w) || /^\/[a-z0-9._-]+\/?$/.test(w) || /^v?\d+(?:\.\d+)+$/.test(w) || /^\d{1,7}$/.test(w)
  || /^[\w./-]+\.(?:js|ts|tsx|jsx|md|json|py|sh|html|css|png|jpg|pdf|txt)$/i.test(w)
  || /^\p{Ll}+(?:[-_.]\p{Ll}+)*$/u.test(w)
  || FORMATTED(w);

// Markdown emphasis and a cut-off tail around a plain word: `*Estado:*` and
// `Proteauto*` in the bold [Tn] blocks the Centrais exchange, `Fonte…` where a
// reader truncates. What is left is a word, or the block's own `[T612]` tag.
// `!?,;` close a sentence ("nunca esquecer!", "obrigado!"): a plain word with them is talk, not a
// password, unless a credential noun sits right before it ("a senha é flamengo!").
// One class per edge, anchored at the start of its run: nested quantifiers here took
// exponential time on a dot leader (`capitulo.......x`) and froze the daily maintain.
const MARKUP_EDGES = /^[*_~]+|(?<![*_~:.…])[*_~:.…]+$/gu;
const SENTENCE_EDGES = /^[*_~]+|(?<![*_~:.…!?,;])[*_~:.…!?,;]+$/gu;
const PLAIN_WORD = /^(?:\p{Lu}?\p{Ll}+|\p{Lu}+)$/u;
const isMarkedUpWord = (w, afterCredentialNoun = false) => {
  const core = w.replace(afterCredentialNoun ? MARKUP_EDGES : SENTENCE_EDGES, '');
  return core !== w && (PLAIN_WORD.test(core) || /^\[T\d{1,5}\]$/.test(core));
};

function mayBeSecret(w, cue = false, afterCredentialNoun = false) {
  // A PIN or numeric password is a candidate only when the message talks about access.
  if (cue && /^\d{4,12}$/.test(w)) return true;
  if (w.length < 6 || w.length > 256 || NOT_A_VALUE(w) || commonForm(w) || isMarkedUpWord(w, afterCredentialNoun)) return false;
  const digits = /[0-9]/.test(w);
  const symbols = /[^\p{L}\p{N}]/u.test(w);
  // CamelCase alone does not make a short word a candidate: product names
  // (LinkedIn, TikTok) are letters-only and switch case. Random letters still
  // get there by entropy.
  const mixedCase = (digits || symbols || w.length >= LETTERS_ONLY_MIN) && /\p{Ll}\p{Lu}|\p{Lu}\p{Ll}+\p{Lu}/u.test(w);
  return digits || symbols || mixedCase || entropy(w) >= 3.5;
}

// A UUID right after a record noun ("conversa 3f2a...", "lead id: ...") names a row,
// and a message that points an agent at a row is not handing it a key. Providers do
// issue keys as UUIDs, so a credential noun in the same three words, or no noun at
// all, keeps the word a candidate.
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RECORD_NOUN = /\b(?:conversa|conversation|chat|lead|pedido|order|ticket|protocolo|atendimento|mensagem|message|cliente|customer|campanha|campaign|lote|batch|onda|id)\b/i;
const CREDENTIAL_NOUN = /\b(?:senha|password|passwd|token|key|chave|secret|segredo|credencial|credential|bearer|api|auth|login|acesso|access)\b/i;
// In SQL the id arrives quoted, cast and behind a snake_case column (`campanha_id = 'uuid'::uuid`):
// strip the wrapping and read underscores as word breaks so the noun is still found.
const bareUuid = (w) => w.replace(/::[a-z_]+$/i, '').replace(/^[('"`\[]+|[)'"`\],;]+$/g, '');
// "a senha é", "token:", "password =": the credential noun is the last thing before the word.
const NOUN_RIGHT_BEFORE = new RegExp(`${CREDENTIAL_NOUN.source}\\s*(?:(?:é|eh|is|was|foi|=|:)\\s*)?$`, 'i');
function isLabeledRecordId(w, before) {
  const glued = /^([\w.]+)=+(.+)$/.exec(w);
  if (glued) { before = `${before} ${glued[1]}`; w = glued[2]; }
  if (!UUID.test(bareUuid(w))) return false;
  const near = before.replace(/_/g, ' ').split(/\s+/).filter(Boolean).slice(-3).join(' ');
  return RECORD_NOUN.test(near) && !CREDENTIAL_NOUN.test(near);
}

// `ssh -o BatchMode=yes`: an option of the command line, not a value handed over.
// A credential noun in the option name keeps the word a candidate.
function isCliOption(w, before) {
  const m = /^([A-Za-z]+)=[^=\s]{1,30}$/.exec(w);
  return Boolean(m) && /(?:^|\s)-o$/.test(before.trimEnd()) && !CREDENTIAL_NOUN.test(m[1]);
}

// Candidate words of a prompt, most random-looking first, capped.
function candidatesOf(text, skip = [], max = 12) {
  const seen = new Set(skip);
  const out = [];
  const cue = CUE.test(text);
  // A candidate is the whole run between spaces, with the same edges the rules
  // use: a password can carry any character, so none of them splits it.
  const words = String(text).replace(PUBLIC_KEY_LINE, ' ').split('\n').flatMap((line) => [...line.matchAll(/\S+/g)]
    .map((m) => ({ w: edgeOf(line.slice(0, m.index), m[0], line.slice(m.index + m[0].length)), before: line.slice(0, m.index) })));
  for (const { w, before } of words) {
    if (seen.has(w) || !mayBeSecret(w, cue, NOUN_RIGHT_BEFORE.test(before)) || isLabeledRecordId(w, before) || isCliOption(w, before) || onlyPinnedPackage(text, w)) continue;
    seen.add(w);
    out.push(w);
  }
  return out.sort((a, b) => entropy(b) * b.length - entropy(a) * a.length).slice(0, max);
}

// Worth a classifier call: the message talks about access, or a candidate looks
// like a credential on its own (long, or three kinds of character).
const KINDS3 = (w) => [/\p{Ll}/u, /\p{Lu}/u, /[0-9]/, /[^\p{L}\p{N}]/u].filter((re) => re.test(w)).length >= 3;
function worthAsking(text, cands) {
  return cands.length > 0 && (CUE.test(text) || cands.some((c) => c.length >= 16 || (c.length >= 8 && KINDS3(c))));
}

// Longest first, so a candidate inside another is not masked twice.
function maskIds(text, cands) {
  let masked = text;
  [...cands].map((c, i) => [c, i]).sort((a, b) => b[0].length - a[0].length)
    .forEach(([c, i]) => { masked = masked.split(c).join(`⟨c${i + 1}:${shape(c)}⟩`); });
  return masked;
}

const LOGIN_Q = 'Is ⟨ID⟩ in `message` the username, login or email used to sign in, given together with a password?';
const PICK = 'Is ⟨ID⟩ in `message` a secret the user is sharing: a password, API key, token or other credential that grants access? '
  + 'Usernames, emails used only as logins, ids, hashes, commit SHAs, plates and codes are not secrets unless the message uses them as the password.';

// One request, many yes/no questions about the same masked message. Returns
// {id: probability} or null when the classifier is unavailable.
async function askNoul(message, questions, cfg) {
  const key = apiKey(cfg);
  if (!key || !Object.keys(questions).length) return null;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), cfg.jev.jobTimeoutMs || 15000);
  try {
    const res = await fetch(cfg.jev.endpoint, {
      method: 'POST',
      signal: ctl.signal,
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: cfg.jev.model,
        state: { message, note: 'Values between ⟨ ⟩ were replaced by an id and their shape: a=lowercase, A=uppercase, 9=digit.' },
        questions: Object.fromEntries(Object.entries(questions).map(([id, instructions]) => [id, { type: 'noul', instructions }])),
      }),
    });
    if (!res.ok) return null;
    const a = ((await res.json()) || {}).answers || {};
    // A partial answer still settles what it answered; a word left without an
    // answer stays pending (protected), instead of the whole batch being dropped.
    const out = Object.fromEntries(Object.keys(questions).map((id) => [id, a[id] && a[id].noul])
      .filter(([, p]) => typeof p === 'number'));
    return Object.keys(out).length ? out : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Judge each candidate from its context. Returns [{value, p, login}], or null when
 * the classifier is unavailable (no key, timeout, error): the caller fails safe.
 */
async function judge(text, cands, cfg) {
  if (!cands.length) return null;
  const questions = {};
  cands.forEach((c, i) => {
    questions[`c${i + 1}`] = PICK.replace('ID', `c${i + 1}`);
    questions[`l${i + 1}`] = LOGIN_Q.replace('ID', `c${i + 1}`);
  });
  const a = await askNoul(maskIds(text.slice(0, 8000), cands), questions, cfg);
  if (!a) return null;
  const verdicts = cands.map((value, i) => ({ value, p: a[`c${i + 1}`], login: a[`l${i + 1}`] || 0 }))
    .filter((v) => typeof v.p === 'number');
  return verdicts.length ? verdicts : null;
}

module.exports = { classify, mask, isCandidate, apiKey, askNoul, judge, candidatesOf, maskIds, mayBeSecret, worthAsking, CUE, FORMATTED };

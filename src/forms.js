'use strict';
// Shapes that are never a credential by themselves. A code identifier, a file
// name, an e-mail, a session name or a formatted number only becomes a secret
// through explicit context ("senha:", "token:", a credential field), never
// through how it looks. The opposite list, `strongShape`, is what stays
// protected when nothing can judge a word: a known provider prefix or a long
// random-looking run.

const { entropy } = require('./entropy');

// Dates, times, percentages and formatted numbers are data, not credentials. A
// message quoting a data window ("15/03/2024 a 28/02/2025") or a rate ("40,53%")
// held those words as pending for the whole session when the classifier was down.
// A digits-only PIN is not affected: the callers check it before this runs.
const FORMATTED = (w) => /^\d{1,2}[/.-]\d{1,2}(?:[/.-](?:\d{2}|\d{4}))?$/.test(w)
  || /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/.test(w)
  || /^\d{1,2}(?::\d{2}){1,2}$/.test(w) || /^\d{1,2}h\d{2}$/.test(w)
  || /^[+-]?\d{1,3}(?:([.,])\d{3})(?:\1\d{3})*(?:[.,]\d{1,2})?%?$/.test(w)
  || /^[+-]?\d+(?:[.,]\d+)?%$/.test(w) || /^[+-]?\d+,\d{1,2}$/.test(w);

// One word of a name: user, User, USER, each with up to four trailing digits.
const WORD = /^(?:[a-z]+|[A-Z][a-z]+|[A-Z]{2,})\d{0,4}$/;

// camelCase / PascalCase made of real syllable-sized words (updateUserByEmail,
// getHTTPResponse). Random letters switch case on single characters, so some
// piece comes out shorter than two letters.
const ACRONYM = /^(?:ID|IDS|URL|URI|HTTP|HTTPS|API|SQL|JSON|XML|HTML|CSS|UI|UUID|SDK|CPF|CNPJ|SMS|PDF|CSV|JWT|SSH|TCP|DNS|CLI|OTP|PIN)$/;

function isCamelIdentifier(w) {
  if (!/^[A-Za-z]+\d{0,4}$/.test(w) || !/[a-z][A-Z]/.test(w)) return false;
  const pieces = w.replace(/\d+$/, '').split(/(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/);
  if (pieces.length < 2 || !pieces.every((p) => /^[A-Z]?[a-z]+$/.test(p) || ACRONYM.test(p)) || pieces.some((p) => p.length < 2)) return false;
  // Short joiners (By, To, Id) are fine between real words; a string made mostly
  // of them is random letters that happen to switch case.
  return pieces.filter((p) => p.length >= 4).length >= Math.max(2, Math.ceil(pieces.length / 2));
}

// snake_case, kebab-case, UPPER_SNAKE and dotted names: runs of words joined by
// - _ or . (user_id_42, config.db.host, max-width).
function isNameIdentifier(w) {
  const runs = w.split(/[-_.]/);
  return runs.length >= 2 && runs.every((r) => WORD.test(r) || isCamelIdentifier(r) || /^\d{1,4}[a-z]{1,4}$/.test(r) || /^\d{1,4}$/.test(r))
    && runs.some((r) => /^[A-Za-z]{2,}/.test(r));
}

// Two or more uppercase words joined by hyphens: how sessions get named.
const isSessionName = (w) => /^[A-Z]{2,}\d{0,4}(?:-[A-Z]{2,}\d{0,4})+$/.test(w);

// `.env.local`, `.gitignore`, `next.config.mjs`, `relatorio-final.pdf`, `src/app/page.tsx`.
function isFileName(w) {
  const segs = w.split('/');
  const last = segs[segs.length - 1];
  if (!last || segs.some((s, i) => !s && i !== 0 && i !== segs.length - 1)) return false;
  const dir = segs.slice(0, -1).filter((s) => s && s !== '~' && s !== '.' && s !== '..');
  const stem = (s) => s.replace(/^\./, '').split(/[-_.]/).every((r) => WORD.test(r) || isCamelIdentifier(r) || /^\d{1,4}$/.test(r));
  if (dir.some((s) => !stem(s))) return false;
  if (/^\.[a-z][a-z0-9_.-]*$/.test(last)) return last.slice(1).split(/[-_.]/).every((r) => /^[a-z]+\d{0,4}$/.test(r));
  const dot = last.lastIndexOf('.');
  return dot > 0 && /^[a-z][a-z0-9]{0,5}$/.test(last.slice(dot + 1)) && stem(last.slice(0, dot)) && /[A-Za-z]{2}/.test(last.slice(0, dot));
}

// `envios-*.json`, `!ibge/*.csv`, `logs/**/*.log`: a gitignore or shell glob over file names. The wildcard
// stands for a word, so what is left must be a file name or a path.
function isGlob(w) {
  if (!/[*?]/.test(w)) return false;
  const plain = w.replace(/^[!/]+/, '').replace(/\*+|\?/g, 'wild');
  return isFileName(plain) || isPath(plain);
}

// `auth/updateUserByEmail`, `src/app`, `~/projetos/keyfence`: a path whose every part is a word, an
// identifier or a file name. A base64 chunk with slashes has parts that are none of those.
function isPath(w) {
  if (!w.includes('/') || /\s/.test(w)) return false;
  const parts = w.split('/').filter((x) => x && x !== '~' && x !== '.' && x !== '..');
  const word = (x) => WORD.test(x) || isCamelIdentifier(x) || isNameIdentifier(x) || isFileName(x) || /^\d{1,4}$/.test(x);
  return parts.length >= 1 && parts.every((x) => word(x) && (x.match(/[A-Za-z]/g) || []).length >= 3);
}

// `npx --yes name@1.2.3`: a pinned package handed to a package runner, quoted in every deploy command.
// The runner right before it is what says so: alone, `word@12.11.1990` is as often a password.
const SEMVER = '(?:0|[1-9]\\d{0,3})\\.(?:0|[1-9]\\d{0,4})\\.(?:0|[1-9]\\d{0,5})(?:-(?:alpha|beta|rc|next|canary|dev|pre)(?:\\.\\d{1,8}){0,3})?';
const PACKAGE_NAME = '(?:@[a-z0-9-]{1,40}(?:\\.[a-z0-9-]{1,40}){0,3}\\/)?[a-z0-9-]{1,60}(?:\\.[a-z0-9-]{1,40}){0,3}';
const RUNNER = '(?:npx|bunx|pnpx|(?:npm|pnpm|yarn|bun)[ \\t]+(?:i|install|add|dlx|x|exec))';
// A closed list of flags that take no value: after `-p`, `--token` or any other flag the word stays judged.
const FLAG = '(?:-y|--yes|-g|--global|-D|--save-dev|-E|--save-exact|-q|--quiet|--prefer-offline)';
const PINNED = new RegExp(`(?<![\\w./-])${RUNNER}(?:[ \\t]+${FLAG}){0,6}[ \\t]+(${PACKAGE_NAME}@${SEMVER})(?![\\w@+-]|\\.\\w)`, 'g');

const PINNED_WORD = new RegExp(`^${PACKAGE_NAME}@${SEMVER}$`);

// Where each pinned package starts, worked out once per text: a pasted log can name thousands.
let spots = { text: null, byWord: new Map() };
function pinnedSpots(text) {
  if (spots.text !== text) {
    spots = { text, byWord: new Map() };
    for (const m of text.matchAll(PINNED)) {
      if (!spots.byWord.has(m[1])) spots.byWord.set(m[1], new Set());
      spots.byWord.get(m[1]).add(m.index + m[0].length - m[1].length);
    }
  }
  return spots.byWord;
}

// True when every place `w` shows up in the text is that position. One bare mention keeps it judged.
function onlyPinnedPackage(text, w) {
  // Only a word shaped like a package pays for a pass over the whole text.
  if (!PINNED_WORD.test(w)) return false;
  const s = String(text);
  const at = pinnedSpots(s).get(w);
  if (!at) return false;
  for (let i = s.indexOf(w); i >= 0; i = s.indexOf(w, i + 1)) if (!at.has(i)) return false;
  return true;
}

// A pasted markup tag (`</nav-header>`, `<my-component>`): a placeholder, not a value.
const isMarkupTag = (w) => /^<\/?[A-Za-z][\w-]*(?:\s[^<>]*)?\/?>$/.test(w);

// Message ids of WhatsApp Web / multi-device (`3EB0` plus hex), which `central msgs`, logs and
// hand-offs quote all day. An id names a message; it grants nothing.
const isMessageId = (w) => /^3EB0[0-9A-F]{16,28}$/.test(w);

// Short lowercase hex with letters and digits (`d9ff153`, a `sha256[:8]`): a commit or a hash
// prefix that sessions quote to name a value without showing it. Too short to be a key.
const isShortHash = (w) => /^(?=[a-f]*\d)(?=\d*[a-f])[0-9a-f]{7,12}$/.test(w);

// The reference a monitor event carries after `ref:`: an id of 6 to 16 lowercase letters and
// digits, a hyphen and the 64-hex hash of the event contract (`hn9abcdefg-<64 hex>`). It names
// an event; it opens nothing. A provider prefix (`sk-`, `ghp_`...) is judged before this form.
// A session name in capitals can come first, with the event kind after it (`CENTRAL-WHATSAPP-vip-hn9u08zc1k`): the event id alone, or with the hash.
const isEventRef = (w) => {
  const m = /^((?:[A-Z][A-Z0-9]*-)+(?:[a-z]{2,12}-)?)?([a-z0-9]{6,16})(-[0-9a-f]{64})?$/.exec(w);
  return Boolean(m) && /[a-z]/.test(m[2]) && (Boolean(m[3]) || (Boolean(m[1]) && /\d/.test(m[2])));
};

// The id the Central gives an autonomy event, passed as `central-enviar texto --autonomia <id>`:
// `ev_autonomia_<kind>_<epoch ms>_<suffix>`. It names the event whose reply is being sent; it opens nothing.
const isAutonomiaEventId = (w) => /^ev_autonomia_[a-z0-9]{1,4}_\d{10,13}_[a-z0-9]{4,12}$/.test(w);

// A media file the bot (segsclaw) downloads to /tmp/segsclaw-media: `<prefix>_<epoch ms>_<last 8 of the message id>.<ext>`
// (img, doc, sticker, audio-bruto...). It names a file the bot already holds; it opens nothing.
const isMediaFileName = (w) => /^[a-z]+(?:-[a-z]+)*_1[5-9]\d{11}_[A-Za-z0-9]{8}\.(?:jpe?g|png|webp|gif|ogg|oga|opus|mp[34]|m4a|wav|pdf|docx?|xlsx?|pptx?|csv|txt|json|bin)$/.test(w);

// The mark `central sessoes avisar` put after `ref:` until 22/10/2026: `aviso-leis-<epoch>-<8 or 64 hex>`.
// It names one delivery of a notice between sessions; it opens nothing.
const isAvisoRef = (w) => /^aviso-leis-\d{10,13}-[0-9a-f]{8}(?:[0-9a-f]{56})?$/.test(w);

// A reference to a variable, not its value: `$NOME`, `${NOME}`, a grep anchor `^NOME=`,
// an assignment with nothing after the sign `NOME=`. Only when the name is made of words
// UPPER_SNAKE or lower_snake words (the way variables are named), so a password that
// starts with `$` and mixes case or digits stays a candidate.
const isVarRef = (w) => {
  const m = /^(?:\$\{?|\^)?([A-Za-z_][A-Za-z0-9_]*)\}?(=?)$/.exec(w);
  if (!m || (w === m[1])) return false;
  const name = m[1];
  return name.length >= 4 && (/^[A-Z]+\d{0,2}(?:_[A-Z]+\d{0,2})*$/.test(name) || /^[a-z]+\d{0,2}(?:_[a-z]+\d{0,2})*$/.test(name));
};

const isEmail = (w) => /^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/.test(w);

// `user@10.0.0.5` is where ssh connects to: the key or password travels apart from it.
const OCTET = '(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)';
const LOGIN_AT_IP = new RegExp(`^[a-z_][a-z0-9_-]{0,31}@${OCTET}(?:\\.${OCTET}){3}$`);

/**
 * Which common form a word has, or null. Order matters only for the label.
 * A password that happens to look like one of these is still caught by an
 * explicit label ("senha: x"); only the shape alone says nothing.
 */
function commonForm(w) {
  const s = String(w);
  if (FORMATTED(s)) return 'formatted';
  if (isEmail(s)) return 'email';
  if (LOGIN_AT_IP.test(s)) return 'host';
  if (isMessageId(s)) return 'id';
  if (isEventRef(s) || isAvisoRef(s) || isAutonomiaEventId(s)) return 'eventref';
  if (isShortHash(s)) return 'hash';
  if (isFileName(s)) return 'file';
  if (isPath(s)) return 'path';
  if (isGlob(s)) return 'glob';
  if (isMarkupTag(s)) return 'markup';
  if (isVarRef(s)) return 'varref';
  if (isSessionName(s)) return 'session';
  if (isCamelIdentifier(s)) return 'identifier';
  if (isNameIdentifier(s)) return 'name';
  return null;
}

// Provider prefixes that are credentials wherever they appear.
const KNOWN_PREFIX = /^(?:sk[-_]|pk_(?:live|test)_|rk_(?:live|test)_|gh[pousr]_|github_pat_|glpat-|xox[abprs]-|xapp-|AKIA|ASIA|AIza|ya29\.|eyJ|npm_|pypi-|SG\.|shpat_|hf_|gsk_|r8_|xai-|pplx-|whsec_|dop_v1_|sbp_|tskey-|ntn_|lin_api_|re_[A-Za-z0-9]{20,}$)/;

const classes = (s) => [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(s)).length;

/**
 * A word that stays protected even when no classifier is there to judge it: a
 * known provider prefix, or a long run of random-looking characters.
 */
function strongShape(w) {
  const s = String(w);
  if (KNOWN_PREFIX.test(s) && s.length >= 12) return true;
  if (commonForm(s)) return false;
  if (s.length >= 32 && classes(s) >= 3 && entropy(s) >= 3.5) return true;
  // Hex and UUID: an API key as often as a hash, and indistinguishable by shape.
  if (s.length >= 32 && /^[0-9a-f-]+$/i.test(s)) return true;
  return s.length >= 40 && /^[A-Za-z0-9+/_=-]+$/.test(s) && entropy(s) >= 4;
}

// A public key line (`ssh-ed25519 AAAA... user@host`) opens authorized_keys and is meant to be shared:
// a label before it ("chave:") must not turn the key type, or the line, into a secret.
// A private key has its own BEGIN header rule and is untouched.
const KEY_TYPE = '(?:sk-)?(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521))(?:@openssh\\.com)?';
const PUBLIC_KEY = new RegExp(`^${KEY_TYPE}(?:\\s+[A-Za-z0-9+/]{20,}={0,3})?(?:\\s|$)`);
const PUBLIC_KEY_LINE = new RegExp(`${KEY_TYPE}(?:\\s+[A-Za-z0-9+/]{20,}={0,3}(?:[ \\t]+\\S+)?)?`, 'g');

module.exports = { FORMATTED, commonForm, onlyPinnedPackage, isAutonomiaEventId, isMediaFileName, PUBLIC_KEY, PUBLIC_KEY_LINE, strongShape, isCamelIdentifier, isNameIdentifier, isSessionName, isFileName, isEmail };

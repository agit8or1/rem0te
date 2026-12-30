/**
 * 0.186 (§176, R08): what a configured secret must be before the API boots.
 *
 * configuration.ts already refused a missing, placeholder or short
 * JWT_SECRET, a placeholder LAUNCHER_TOKEN_SECRET and a malformed or zero
 * ENCRYPTION_KEY, and 0.183 (§173) refused a launcher secret equal to the
 * session secret. These are the rest, in one place, so boot fails rather
 * than a request finding out:
 *
 *   - LAUNCHER_TOKEN_SECRET at least 32 characters (it was 16);
 *   - none of the three made of fewer than MIN_DISTINCT_CHARS distinct
 *     characters ('a' × 64 is 64 characters and no secret);
 *   - ENCRYPTION_KEY different from both signing secrets;
 *   - HEALTH_TOKEN and AUDIT_EXPORT_TOKEN, which are optional, when set: at
 *     least 24 characters, not trivially repetitive, and none of the others;
 *   - 0.262 (§265): SESSION_RECORDING_KEY, optional (session recordings are
 *     kept only when it and SESSION_RECORDING_DIR are set), when set: 64 hex
 *     characters (AES-256-GCM), not all zeros, not trivially repetitive, and
 *     none of the other secrets.
 *   - 0.302 (rec.key-rotation): SESSION_RECORDING_KEY_PREVIOUS, optional, the
 *     keys recordings written before a change of key are still read with:
 *     comma-separated, each held to the same rule, none equal to the current
 *     key, another previous one or any other secret, and at most
 *     RECORDING_PREVIOUS_MAX of them.
 *
 * Pure: no imports, no environment read; configuration.ts hands it the parsed
 * values. It never echoes a value, only the name and the rule.
 */
export const LAUNCHER_SECRET_MIN = 32;
export const MIN_DISTINCT_CHARS = 8;
export const OPTIONAL_TOKEN_MIN = 24;
export const OPTIONAL_TOKENS = ['HEALTH_TOKEN', 'AUDIT_EXPORT_TOKEN'] as const;
export const REQUIRED_SECRETS = ['JWT_SECRET', 'LAUNCHER_TOKEN_SECRET', 'ENCRYPTION_KEY'] as const;
/** 0.262 (§265): the key session recordings are encrypted with at rest. */
export const RECORDING_KEY = 'SESSION_RECORDING_KEY' as const;
/** 0.302 (rec.key-rotation): the keys earlier recordings may still be sealed under. */
export const RECORDING_KEY_PREVIOUS = 'SESSION_RECORDING_KEY_PREVIOUS' as const;
export const RECORDING_PREVIOUS_MAX = 4;

export interface SecretProblem { path: string; message: string }

const distinct = (v: string) => new Set(v).size;
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export function secretProblems(c: Partial<Record<(typeof REQUIRED_SECRETS)[number] | (typeof OPTIONAL_TOKENS)[number] | typeof RECORDING_KEY | typeof RECORDING_KEY_PREVIOUS, string | undefined>>): SecretProblem[] {
  const out: SecretProblem[] = [];
  const launcher = c.LAUNCHER_TOKEN_SECRET;
  if (!launcher || launcher.length < LAUNCHER_SECRET_MIN) {
    out.push({ path: 'LAUNCHER_TOKEN_SECRET', message: `LAUNCHER_TOKEN_SECRET must be at least ${LAUNCHER_SECRET_MIN} characters — generate one: openssl rand -hex 32` });
  }
  for (const name of REQUIRED_SECRETS) {
    const v = c[name];
    if (typeof v === 'string' && v.length > 0 && distinct(v) < MIN_DISTINCT_CHARS) {
      out.push({ path: name, message: `${name} is too repetitive to be a secret (fewer than ${MIN_DISTINCT_CHARS} distinct characters) — generate one: openssl rand -hex 32` });
    }
  }
  const enc = c.ENCRYPTION_KEY;
  if (enc && ((c.JWT_SECRET && same(enc, c.JWT_SECRET)) || (launcher && same(enc, launcher)))) {
    out.push({ path: 'ENCRYPTION_KEY', message: 'ENCRYPTION_KEY must differ from JWT_SECRET and LAUNCHER_TOKEN_SECRET — generate a separate key' });
  }
  for (const name of OPTIONAL_TOKENS) {
    const v = c[name];
    if (v === undefined || v === '') continue;
    if (v.length < OPTIONAL_TOKEN_MIN || distinct(v) < MIN_DISTINCT_CHARS) {
      out.push({ path: name, message: `${name}, when set, must be at least ${OPTIONAL_TOKEN_MIN} random characters — generate one: openssl rand -hex 32` });
    } else if (REQUIRED_SECRETS.some((r) => c[r] && same(v, c[r]!))) {
      out.push({ path: name, message: `${name} must not reuse JWT_SECRET, LAUNCHER_TOKEN_SECRET or ENCRYPTION_KEY` });
    }
  }
  const rk = c[RECORDING_KEY];
  if (rk !== undefined && rk !== '') {
    if (!/^[0-9a-fA-F]{64}$/.test(rk) || /^0+$/.test(rk) || distinct(rk) < MIN_DISTINCT_CHARS) {
      out.push({ path: RECORDING_KEY, message: `${RECORDING_KEY}, when set, must be 64 random hex characters (32 bytes) — generate one: openssl rand -hex 32` });
    } else if ([...REQUIRED_SECRETS, ...OPTIONAL_TOKENS].some((r) => c[r] && same(rk, c[r]!))) {
      out.push({ path: RECORDING_KEY, message: `${RECORDING_KEY} must not reuse another secret — generate a separate key` });
    }
  }
  const prev = c[RECORDING_KEY_PREVIOUS];
  if (prev !== undefined && prev.trim() !== '') {
    const list = prev.split(',').map((x) => x.trim());
    const others = [...REQUIRED_SECRETS, ...OPTIONAL_TOKENS].map((r) => c[r]).filter((v): v is string => !!v);
    if (!rk) {
      out.push({ path: RECORDING_KEY_PREVIOUS, message: `${RECORDING_KEY_PREVIOUS} needs ${RECORDING_KEY}: recordings are written under the current key and only read under previous ones` });
    } else if (list.length > RECORDING_PREVIOUS_MAX) {
      out.push({ path: RECORDING_KEY_PREVIOUS, message: `${RECORDING_KEY_PREVIOUS} holds at most ${RECORDING_PREVIOUS_MAX} keys — re-encrypt the recordings (scripts/session-recording-rekey.mjs) and remove the oldest` });
    } else if (list.some((k) => !/^[0-9a-fA-F]{64}$/.test(k) || /^0+$/.test(k) || distinct(k) < MIN_DISTINCT_CHARS)) {
      out.push({ path: RECORDING_KEY_PREVIOUS, message: `${RECORDING_KEY_PREVIOUS}, when set, is a comma-separated list of 64-hex keys (each 32 random bytes)` });
    } else if (list.some((k, i) => same(k, rk) || list.findIndex((x) => same(x, k)) !== i || others.some((o) => same(k, o)))) {
      out.push({ path: RECORDING_KEY_PREVIOUS, message: `${RECORDING_KEY_PREVIOUS} must not repeat ${RECORDING_KEY}, one of its own keys or another secret` });
    }
  }
  return out;
}

/**
 * 0.271 (§274): Agit8or Connect's master key, CONNECT_MASTER_KEY in api.env.
 * It seals every connection's Ed25519 private key (AES-256-GCM, associated
 * data bound to the row), so the database alone never holds a usable key:
 * the protocol requires the master key to live outside the database
 * (PROTOCOL.md §2). When set it must be exactly 64 hex characters (32
 * bytes), not trivially repetitive, and none of the other secrets;
 * CONNECT_MASTER_KEY_PREVIOUS (rewrap after a change of key) likewise and
 * different from the current one. With AGIT8OR_CONNECT=on the key and a
 * canonical https CONNECT_PUBLIC_BASE are required. Never echoes a value.
 */
export const CONNECT_KEY_RE = /^[0-9a-f]{64}$/i;
export function connectProblems(c: Partial<Record<'AGIT8OR_CONNECT' | 'CONNECT_MASTER_KEY' | 'CONNECT_MASTER_KEY_PREVIOUS' | 'CONNECT_PUBLIC_BASE' | (typeof REQUIRED_SECRETS)[number] | (typeof OPTIONAL_TOKENS)[number], string | undefined>>): SecretProblem[] {
  const out: SecretProblem[] = [];
  const others = [...REQUIRED_SECRETS, ...OPTIONAL_TOKENS].map((n) => c[n]).filter((v): v is string => typeof v === 'string' && v.length > 0);
  for (const name of ['CONNECT_MASTER_KEY', 'CONNECT_MASTER_KEY_PREVIOUS'] as const) {
    const v = c[name];
    if (v === undefined || v === '') continue;
    if (!CONNECT_KEY_RE.test(v) || /^0+$/.test(v) || distinct(v) < MIN_DISTINCT_CHARS) {
      out.push({ path: name, message: `${name}, when set, must be 64 random hex characters (32 bytes) — generate one: openssl rand -hex 32` });
    } else if (others.some((o) => same(o, v))) {
      out.push({ path: name, message: `${name} must not reuse JWT_SECRET, LAUNCHER_TOKEN_SECRET, ENCRYPTION_KEY or an operator token` });
    }
  }
  if (c.CONNECT_MASTER_KEY && c.CONNECT_MASTER_KEY_PREVIOUS && same(c.CONNECT_MASTER_KEY, c.CONNECT_MASTER_KEY_PREVIOUS)) {
    out.push({ path: 'CONNECT_MASTER_KEY_PREVIOUS', message: 'CONNECT_MASTER_KEY_PREVIOUS must differ from CONNECT_MASTER_KEY' });
  }
  if (c.AGIT8OR_CONNECT === 'on') {
    if (!c.CONNECT_MASTER_KEY) out.push({ path: 'CONNECT_MASTER_KEY', message: 'AGIT8OR_CONNECT=on needs CONNECT_MASTER_KEY (64 hex characters, kept in api.env, never in the database) — generate one: openssl rand -hex 32' });
    if (!canonicalHttpsBase(c.CONNECT_PUBLIC_BASE ?? '')) {
      out.push({ path: 'CONNECT_PUBLIC_BASE', message: 'AGIT8OR_CONNECT=on needs CONNECT_PUBLIC_BASE: the https address peers reach Connect at, lower case, no trailing slash (for example https://rmm.example.com/api/v1/connect)' });
    }
  }
  return out;
}

/** An https URL with a lower-case host, no user info, query, fragment or trailing slash. */
function canonicalHttpsBase(b: string): boolean {
  let u: URL;
  try { u = new URL(b); } catch { return false; }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || b.endsWith('/')) return false;
  if (!/^[a-z0-9.-]{1,253}$/.test(u.hostname)) return false;
  return `${u.protocol}//${u.host}${u.pathname === '/' ? '' : u.pathname}` === b && u.pathname.split('/').slice(1).every((seg) => seg === '' ? u.pathname === '/' : /^[A-Za-z0-9._~-]{1,64}$/.test(seg));
}

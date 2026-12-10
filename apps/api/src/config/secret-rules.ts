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
 *     least 24 characters, not trivially repetitive, and none of the others.
 *
 * Pure: no imports, no environment read; configuration.ts hands it the parsed
 * values. It never echoes a value, only the name and the rule.
 */
export const LAUNCHER_SECRET_MIN = 32;
export const MIN_DISTINCT_CHARS = 8;
export const OPTIONAL_TOKEN_MIN = 24;
export const OPTIONAL_TOKENS = ['HEALTH_TOKEN', 'AUDIT_EXPORT_TOKEN'] as const;
export const REQUIRED_SECRETS = ['JWT_SECRET', 'LAUNCHER_TOKEN_SECRET', 'ENCRYPTION_KEY'] as const;

export interface SecretProblem { path: string; message: string }

const distinct = (v: string) => new Set(v).size;
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export function secretProblems(c: Partial<Record<(typeof REQUIRED_SECRETS)[number] | (typeof OPTIONAL_TOKENS)[number], string | undefined>>): SecretProblem[] {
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
  return out;
}

// §202 (0.208, sec.isolation-review-1215): no secret reaches a log line or an
// audit record's meta.
//
// Two places a value written by the API outlives the request: a Logger (or
// console) line, which goes to the journal and whoever reads it, and an
// ActivityLog row's `meta`, which is sealed (0.28) and cannot be scrubbed
// afterwards. Neither may carry a password, a token, a key or a secret.
//
// The reading is lexical, over apps/api/src with comments removed and string
// text dropped (a template's ${…} kept):
//
//   - every call `this.log.x(`, `this.logger.x(`, `log.x(`, `logger.x(`,
//     `Logger.x(` and `console.x(` (x one of log, warn, error, debug,
//     verbose, fatal, info), and every object literal after `meta:`;
//   - in those, an identifier whose last name is a secret's (SECRET_NAME) is
//     a finding unless it is used as a yes/no: preceded by `!!` or `!`, or
//     followed by `?` (a ternary or optional chain's condition), `!==`,
//     `===`, `!=`, `==`, `&&` or `||`. Object keys are not values and are
//     dropped, so `credentialReleased: !!password` passes and
//     `password: dto.password` does not;
//   - `meta: <expression>` that is not an object literal hands a whole
//     object to the audit record; each such site is listed in
//     WHOLE_META_REVIEWED with what the object is, and a new one fails.
//
// No file, directory or call is excluded wholesale. A name that matches but
// is not a secret (a count called `credential`) is an entry in
// REVIEWED_VALUES with its reason, matched by file and exact expression.

export const SECRET_NAME = /^(password|passwd|newPassword|oldPassword|currentPassword|candidatePassword|oneTimePassword|secret|clientSecret|webhookSecret|deviceSecret|agentSecret|sharedSecret|token|rawToken|accessToken|refreshToken|idToken|bearer|authorization|cookie|rawKey|apiKey|privateKey|secretKey|passphrase|otp|totp|totpSecret|recoveryCode|plaintext|credential|credentials)$/i;

const CALL = /(?:\bthis\.(?:log|logger)|(?<![\w.$])(?:log|logger|Logger|console))\.(?:log|warn|error|debug|verbose|fatal|info)\(/g;

/** Reviewed matches that are not secrets: `file|expression` → reason. */
export const REVIEWED_VALUES = new Map([
  ['apps/api/src/common/route-controls-inventory.ts|s.credential', 'a count of routes whose declared object scope is `credential` (the start-up line), not a credential'],
]);

/** Every `meta: <not an object literal>` site: `file|expression` → what the object is. */
export const WHOLE_META_REVIEWED = new Map([
  ['apps/api/src/tenants/tenants.service.ts|dto as Record<string, unknown>', 'UpdateTenantDto, UpdateBrandingDto and UpdateSettingsDto: a name, branding text, password-policy switches and the relay host and public key; none carries a secret'],
  ['apps/api/src/sites/sites.service.ts|dto as Record<string, unknown>', 'the site DTO: name, address and contact text'],
  ['apps/api/src/notes/notes.service.ts|dto as Record<string, unknown>', 'a note\'s DTO: its text and pin flag, which the audit has always recorded'],
  ['apps/api/src/psa/psa.service.ts|ids', 'the PSA auto-ticket request\'s record ids'],
  ['apps/api/src/support-requests/support-requests.service.ts|detail', 'a support request\'s state change: ids, the new state and a reason'],
  ['apps/api/src/script-library/script-library.service.ts|this.versionMeta(s, v)', 'a script version\'s name, number, digests and risk, never its content'],
]);

export function stripComments(s) {
  return s.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(^|[^:'"`\\])\/\/[^\n]*/g, (m, p) => p + ' '.repeat(m.length - p.length));
}

/** The balanced text from src[i] (an opening bracket) to its close, skipping strings. */
export function balanced(src, i) {
  const open = src[i], close = { '(': ')', '{': '}', '[': ']' }[open];
  let d = 0, q = null;
  for (let j = i; j < src.length; j++) {
    const c = src[j];
    if (q) { if (c === '\\') { j++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; continue; }
    if (c === open) d++;
    else if (c === close) { d--; if (d === 0) return src.slice(i, j + 1); }
  }
  return src.slice(i);
}

/** String text dropped (a template keeps its ${…} expressions). */
export function exprsOnly(text) {
  return text.replace(/`(?:[^`\\]|\\.)*`|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"/g, (s) => (s.startsWith('`') ? ` ${(s.match(/\$\{[^}]*\}/g) ?? []).join(' ')} ` : ' '));
}

/** The expression starting at src[i], up to a comma, close or newline at its own depth. */
function valueAt(src, i) {
  let d = 0, q = null, j = i;
  for (; j < src.length; j++) {
    const c = src[j];
    if (q) { if (c === '\\') { j++; continue; } if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; continue; }
    if ('([{<'.includes(c)) d++;
    else if (')]}>'.includes(c)) { if (d === 0) break; d--; }
    else if ((c === ',' || c === ';' || c === '\n') && d === 0) break;
  }
  return src.slice(i, j).trim();
}

const REF = /(?<![\w$.'"])((?:[A-Za-z_$][\w$]*\??\.)*)([A-Za-z_$][\w$]*)(?![\w$])/g;

/** Secret-named references in `exprs` that are used as a value, not as a yes/no. */
export function secretValues(exprs) {
  const out = [];
  for (const m of exprs.matchAll(REF)) {
    if (!SECRET_NAME.test(m[2])) continue;
    const before = exprs.slice(0, m.index).replace(/\s+$/, '');
    const after = exprs.slice(m.index + m[0].length).replace(/^\s+/, '');
    if (/^\s*:/.test(after) && /[{,(]\s*$/.test(before)) continue;      // an object key
    if (after.startsWith('(')) continue;                                   // a call: its result is judged by its own name
    if (/!$/.test(before)) continue;                                       // !x, !!x
    if (/^(\?(?![.?])|!==|===|!=|==|&&|\|\|)/.test(after)) continue;       // x ? …, x === …, x && …
    out.push(m[0].replace(/\?\./g, '.'));
  }
  return out;
}

/**
 * Findings in one file's source. `file` is its path from the repository
 * root, used for the reviewed lists.
 */
export function secretLoggingFindings(file, raw) {
  const src = stripComments(raw);
  const line = (i) => src.slice(0, i).split('\n').length;
  const findings = [];
  for (const m of src.matchAll(CALL)) {
    const args = balanced(src, m.index + m[0].length - 1);
    for (const v of secretValues(exprsOnly(args))) {
      if (!REVIEWED_VALUES.has(`${file}|${v}`)) findings.push(`${file}:${line(m.index)}: a log line carries ${v}`);
    }
  }
  for (const m of src.matchAll(/\bmeta\s*:\s*/g)) {
    const at = m.index + m[0].length;
    if (src[at] === '{') {
      for (const v of secretValues(exprsOnly(balanced(src, at)))) {
        if (!REVIEWED_VALUES.has(`${file}|${v}`)) findings.push(`${file}:${line(m.index)}: an audit record's meta carries ${v}`);
      }
      continue;
    }
    // A parameter or type annotation (`meta: Record<…>`), not a value.
    const prev = src.slice(Math.max(0, m.index - 1), m.index);
    const expr = valueAt(src, at);
    if (/^(Record<|Prisma\.|unknown\b|undefined\b|string\b|object\b|Json)/.test(expr) || prev === '?' || /^[A-Z]\w*(<|\b)/.test(expr) && !/^[A-Z]\w*\./.test(expr)) continue;
    if (!WHOLE_META_REVIEWED.has(`${file}|${expr}`)) findings.push(`${file}:${line(m.index)}: an audit record's meta is a whole object (${expr}); list it in WHOLE_META_REVIEWED with what it holds, or write the fields out`);
  }
  return findings;
}

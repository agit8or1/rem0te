/**
 * Alert changes and the events they owe ClientSt0r (0.292, §298; closes the
 * crash window §288 left). Every alert change that owes an event records it
 * with `AlertEventsService.owe(tx, …)` inside the change's own transaction;
 * this finds any that does not. Pure: source text in, problems out. Used by
 * check-security-invariants.mjs §298 and apps/api/scripts/unit-alert-evidence.mjs
 * (which also feeds it code that breaks each rule).
 *
 * The rules, per file (comments already stripped by the caller):
 *
 *   1. Nothing calls the old `events.emit(…)` / `alertEvents.emit(…)`: the only
 *      way to owe an event is owe(), and the only `.emit(` left on the alert
 *      path is the Connect bridge's, asked by drain when an event is delivered.
 *   2. Every `owe(` is an argument-level call inside a `$transaction(` callback,
 *      and is passed that callback's client (`owe(tx, …)`).
 *   3. Every write of an alert's state (`state`, `ticketId` or
 *      `escalationLevel` in the data of `monitorAlert.update` / `updateMany`,
 *      or raw SQL `UPDATE "MonitorAlert" SET "state"`) is made on the
 *      transaction client inside a `$transaction(` callback that also calls
 *      `owe(tx, …)`.
 *
 * Not covered, by design: creating an alert (`monitorAlert.create`). A raise is
 * owed by the notification pass, which decides it again on every pass until it
 * moves the alert's `nextCheckAt`, after the raise is recorded; a bump of
 * `lastSeenAt`, the title, the detail or the severity owes no event.
 */

/**
 * The index just past the `)` matching the `(` at `open`, skipping strings,
 * template literals (with their `${…}` expressions) and regular-expression-free
 * TypeScript as this repository writes it. -1 when unbalanced.
 */
export function matchParen(src, open) {
  let depth = 0;
  const stack = []; // template literal nesting: the brace depth at each `${`
  let braces = 0;
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (c === "'" || c === '"') {
      for (i++; i < src.length && src[i] !== c; i++) if (src[i] === '\\') i++;
      continue;
    }
    if (c === '`') {
      // Read the template up to its end or an expression.
      for (i++; i < src.length; i++) {
        if (src[i] === '\\') { i++; continue; }
        if (src[i] === '`') break;
        if (src[i] === '$' && src[i + 1] === '{') { stack.push(braces); braces++; i++; break; }
      }
      continue;
    }
    if (c === '{') { braces++; continue; }
    if (c === '}') {
      braces--;
      if (stack.length && stack[stack.length - 1] === braces) {
        // Back inside the template: read on to its end or the next expression.
        stack.pop();
        for (i++; i < src.length; i++) {
          if (src[i] === '\\') { i++; continue; }
          if (src[i] === '`') break;
          if (src[i] === '$' && src[i + 1] === '{') { stack.push(braces); braces++; i++; break; }
        }
      }
      continue;
    }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return i + 1; }
  }
  return -1;
}

/** Every `$transaction(` call's span [start, end) in the source. */
export function transactionSpans(src) {
  const out = [];
  for (const m of src.matchAll(/\$transaction\(/g)) {
    const open = m.index + m[0].length - 1;
    const end = matchParen(src, open);
    if (end > 0) out.push([m.index, end]);
  }
  return out;
}

const innermost = (spans, at) => spans.filter(([a, b]) => a <= at && at < b).sort((x, y) => (y[0] - x[0]))[0] ?? null;

/** The problems in one file, as sentences naming the file and line. */
export function alertEventTxProblems(file, src) {
  const problems = [];
  const line = (at) => src.slice(0, at).split('\n').length;
  const spans = transactionSpans(src);

  for (const m of src.matchAll(/\b(?:events|alertEvents)\.emit\([^)]*'alert\.(?:raised|updated|resolved)'/g)) {
    problems.push(`${file}:${line(m.index)}: ${m[0]}) — an alert event is owed with owe(tx, …) inside the change's transaction, never emitted after it`);
  }

  for (const m of src.matchAll(/\.owe\(/g)) {
    const span = innermost(spans, m.index);
    if (!span) { problems.push(`${file}:${line(m.index)}: owe() outside a $transaction(…) callback`); continue; }
    if (!/^\.owe\(\s*tx\s*,/.test(src.slice(m.index, m.index + 20))) problems.push(`${file}:${line(m.index)}: owe() is not passed the transaction's client (owe(tx, …))`);
  }

  const writes = [];
  for (const m of src.matchAll(/(\b\w+)\.monitorAlert\.(update|updateMany)\(/g)) {
    const open = m.index + m[0].length - 1;
    const end = matchParen(src, open);
    const args = end > 0 ? src.slice(open, end) : '';
    const data = /\bdata:\s*\{/.exec(args);
    if (!data) continue;
    const dOpen = open + data.index + data[0].length - 1;
    // The data object's own first-level keys.
    let depth = 0, i = dOpen, keys = '';
    for (; i < src.length; i++) {
      const c = src[i];
      if (c === '{' || c === '(' || c === '[') depth++;
      else if (c === '}' || c === ')' || c === ']') { depth--; if (depth === 0) break; }
      if (depth === 1) keys += c;
    }
    if (/(?:^|[\s,{])(?:state|ticketId|escalationLevel)\s*:/.test(keys)) writes.push({ at: m.index, client: m[1], what: `monitorAlert.${m[2]}` });
  }
  for (const m of src.matchAll(/(\b\w+)\.\$executeRaw(?:Unsafe)?`UPDATE "MonitorAlert" SET "state"/g)) writes.push({ at: m.index, client: m[1], what: 'UPDATE "MonitorAlert" SET "state"' });
  for (const w of writes) {
    const span = innermost(spans, w.at);
    if (!span) { problems.push(`${file}:${line(w.at)}: ${w.what} changes an alert's state outside a transaction that owes its event`); continue; }
    if (w.client !== 'tx') problems.push(`${file}:${line(w.at)}: ${w.what} inside a transaction but not on its client (tx)`);
    if (!/\.owe\(\s*tx\s*,/.test(src.slice(span[0], span[1]))) problems.push(`${file}:${line(w.at)}: ${w.what} changes an alert's state in a transaction that does not owe its event (owe(tx, …))`);
  }
  return problems;
}

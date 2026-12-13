/**
 * A matcher that replaces a pattern once assembled with `new RegExp` from
 * a variable (0.195). Each is plain string scanning: no pattern is built at
 * run time, so nothing a caller passes can change what is matched or how
 * long matching takes. unit-text-match.mjs covers each, malformed input
 * included.
 */

/**
 * Whether `name` matches `pattern`, where `*` stands for any run of characters
 * (none included) and every other character stands for itself. Only `*` is
 * special: `?`, `[` and `.` are literal, as they were once escaped. Greedy
 * with backtracking to the last star: at most O(name × pattern) steps, never
 * exponential.
 */
export function starGlobMatch(pattern: string, name: string): boolean {
  let p = 0, n = 0, star = -1, mark = 0;
  while (n < name.length) {
    if (p < pattern.length && pattern[p] !== '*' && pattern[p] === name[n]) { p++; n++; }
    else if (p < pattern.length && pattern[p] === '*') { star = p++; mark = n; }
    else if (star !== -1) { p = star + 1; n = ++mark; }
    else return false;
  }
  while (p < pattern.length && pattern[p] === '*') p++;
  return p === pattern.length;
}

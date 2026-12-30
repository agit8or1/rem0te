/**
 * What the screen-reader lab walks (0.159, ux.screen-reader-run). Pure data:
 * no import, no clock. The spec (sr.spec.mjs) runs each step with the real
 * screen reader; the dry run (sr-lab.mjs --dry-run) checks every path is a
 * console page and every step kind is one the spec knows.
 *
 * A path names fixture ids as :main (the Windows device) and :alert (its
 * event alert); `fixturePath` fills them in.
 *
 * Step kinds:
 *   heading  — the reader's own next-heading command, `times` times
 *   landmark — the reader's own next-landmark command
 *   next     — the reader's own next-item command (its virtual cursor)
 *   tab      — the Tab key through the reader; focus must stay on a control
 *   key      — another key through the reader (`key`), `expectFocus` if a control must keep focus
 *   focus    — move focus to `selector` with the page, captured (what the reader says when focus lands)
 *   type     — type `value` into the focused field with the page (not judged: a password is never recorded)
 *   select   — choose option `value` (a fixture id) in `selector` with the page (not judged)
 *   wait     — wait for `selector` to be visible (not judged)
 *
 * `expectHeard` is a regular expression a phrase of that step is expected to
 * match: an observation in the summary, never a failure.
 */

export const STEP_KINDS = ['heading', 'landmark', 'next', 'tab', 'key', 'focus', 'type', 'select', 'wait'];

export const SCENARIOS = [
  {
    id: 'sign-in',
    title: 'Sign in (a refused password, then the right one)',
    path: '/login',
    signedOut: true,
    steps: [
      { kind: 'heading', times: 1 },
      { kind: 'focus', selector: '#username', expectHeard: 'username' },
      { kind: 'type', value: ':email' },
      { kind: 'tab', times: 1, expectHeard: 'password' },
      { kind: 'type', value: ':wrongPassword' },
      { kind: 'key', key: 'Enter', label: 'Enter with a wrong password', expectFocus: true, settle: '[role="alert"]', expectHeard: 'invalid|incorrect|credentials' },
      { kind: 'type', value: ':password', replace: true },
      { kind: 'key', key: 'Enter', label: 'Enter with the right password', expectFocus: false, settleUrlAway: '/login' },
    ],
  },
  {
    id: 'device-list',
    title: 'The device list',
    path: '/endpoints',
    steps: [
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'heading', times: 2 },
      { kind: 'landmark', times: 3 },
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'tab', times: 14 },
    ],
  },
  {
    id: 'device-page',
    title: 'A device page',
    path: '/endpoints/:main',
    steps: [
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'heading', times: 4 },
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'tab', times: 16 },
    ],
  },
  {
    id: 'patch-policy-form',
    title: 'The new patch policy form',
    path: '/patching',
    steps: [
      { kind: 'select', selector: 'main select', value: ':business' },
      { kind: 'wait', selector: 'button:has-text("New policy")' },
      { kind: 'focus', selector: 'button:has-text("New policy")', expectHeard: 'new policy' },
      { kind: 'key', key: 'Enter', label: 'Enter on New policy', expectFocus: true, settle: '#pol-name' },
      { kind: 'focus', selector: '#pol-name', expectHeard: 'name' },
      { kind: 'tab', times: 30 },
    ],
  },
  {
    id: 'alert',
    title: 'An alert and its false-positive dialog',
    path: '/alerts?alert=:alert',
    steps: [
      { kind: 'wait', selector: '[data-testid="alert-questions"]' },
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'heading', times: 9 },
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'tab', times: 10 },
      { kind: 'wait', selector: '[data-testid="fp-open"]' },
      { kind: 'focus', selector: '[data-testid="fp-open"]', expectHeard: 'false positive' },
      { kind: 'key', key: 'Enter', label: 'Enter on Report false positive', expectFocus: true, settle: '[data-testid="fp-dialog"]', expectHeard: 'false positive' },
      { kind: 'tab', times: 4 },
      { kind: 'key', key: 'Escape', label: 'Escape out of the dialog', expectFocus: true },
    ],
  },
  {
    id: 'security-tab',
    title: "The device's Security tab",
    path: '/endpoints/:main?tab=security',
    steps: [
      // A focused search box consumes NVDA's heading keys as typed text.
      { kind: 'wait', selector: '[data-testid="security-policy-effective"] a[href="/security/compliance/policies"]' },
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'heading', times: 6 },
      { kind: 'tab', times: 1, expectHeard: 'security policies' },
      // The last link is followed by browser chrome. Walk the page separately.
      { kind: 'focus', selector: '[data-testid="skip-link"]', expectFocus: true },
      { kind: 'tab', times: 14 },
    ],
  },
];

/** A scenario path with its fixture ids filled in. Refuses an id it does not know. */
export function fixturePath(path, fx) {
  return path.replace(/:([a-z]+)/g, (m, k) => {
    if (!fx || typeof fx[k] !== 'string' || !/^[A-Za-z0-9_-]+$/.test(fx[k])) throw new Error(`fixture has no ${k}`);
    return encodeURIComponent(fx[k]);
  });
}

/** A step value naming a fixture field (":email") filled in. */
export function fixtureValue(v, fx) {
  if (typeof v !== 'string' || !v.startsWith(':')) return v;
  const k = v.slice(1);
  if (!fx || typeof fx[k] !== 'string') throw new Error(`fixture has no ${k}`);
  return fx[k];
}

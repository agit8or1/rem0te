// Only the authenticated walks explicitly anchor the reader before headings.
// The login page starts with a heading and has no console skip link.
export function needsBrowseProbe(steps, step) {
  const before = steps[steps.indexOf(step) - 1];
  return step.kind === 'heading' && before?.kind === 'focus'
    && before.selector === '[data-testid="skip-link"]' && before.expectFocus === true;
}

// Probe backwards from the skip link, before any heading. A delivered H
// means NVDA passed the key to the page. Silence alone proves nothing.
export async function ensureBrowseMode(probe, toggle) {
  if (!await probe()) return;
  await toggle();
  if (await probe()) throw new Error('NVDA still passed the heading shortcut to the page after changing modes');
}

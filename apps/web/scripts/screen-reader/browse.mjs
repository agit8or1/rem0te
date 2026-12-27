// Probe backwards from the skip link, before any heading. A delivered H
// means NVDA passed the key to the page. Silence alone proves nothing.
export async function ensureBrowseMode(probe, toggle) {
  if (!await probe()) return;
  await toggle();
  if (await probe()) throw new Error('NVDA still passed the heading shortcut to the page after changing modes');
}

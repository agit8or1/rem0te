// The shared fixture can grow between viewport runs. Check the real device
// list, including every page, and keep the exact link and uniqueness checks.
export async function securityDeviceLinks(page, id) {
  const links = page.locator('[data-testid="security-device-link"]');
  await links.first().waitFor({ state: 'attached', timeout: 20_000 });
  const pager = page.getByRole('navigation', { name: 'devices pages', exact: true });
  const target = page.locator(`[data-testid="security-device-link"][href="/endpoints/${id}?tab=security"]`);
  let matches = await target.count();
  if (!(await pager.count())) return matches;

  const first = /^Page 1 of (\d+) \(/.exec(await pager.locator('span.tabular-nums').innerText());
  if (!first || Number(first[1]) < 2) throw new Error('Unexpected initial device page');
  const total = Number(first[1]);
  for (let current = 2; current <= total; current++) {
    await pager.getByRole('button', { name: 'Next', exact: true }).click({ timeout: 20_000 });
    // The previous result stays mounted while the next request is in flight.
    await pager.getByText(`Page ${current} of ${total} (`).waitFor({ state: 'visible', timeout: 20_000 });
    matches += await target.count();
  }
  return matches;
}

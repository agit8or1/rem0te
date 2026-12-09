/**
 * The screen-reader lab's walk (0.159, ux.screen-reader-run), run by
 * Playwright with Guidepup: NVDA on Windows, VoiceOver on macOS, whichever is
 * this runner's screen reader. Started only by sr-lab.mjs, which brings up the
 * stack, writes the fixture file (SR_FIXTURE) and judges what this records.
 *
 * Every step appends one line to <part>/steps.jsonl: what the screen reader
 * said during it (Guidepup's spoken phrase log, in order) and what the page
 * held at that moment (whether focus is on the document, the focused
 * element's accessibility snapshot, every open dialog's and every region's
 * first snapshot line). Nothing is judged here; a step that cannot run fails
 * its test, which sr-lab.mjs reports as a broken lab, never as a pass.
 */
import { appendFileSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { screenReaderTest as test } from '@guidepup/playwright';
import { SCENARIOS, fixturePath, fixtureValue } from './scenarios.mjs';
import { snapshotHead } from './judge.mjs';

const FX = JSON.parse(readFileSync(process.env.SR_FIXTURE ?? '', 'utf8'));
const OUT = path.join(FX.part, 'steps.jsonl');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Every phrase, hints included: the record is what a person would hear.
test.use({ screenReaderStartOptions: { capture: true } });

async function pageState(page) {
  const focus = await page.evaluate(() => {
    const a = document.activeElement;
    return { body: !a || a === document.body || a === document.documentElement };
  }).catch(() => ({ body: true, unreadable: true }));
  if (!focus.body) focus.snapshot = await page.locator(':focus').first().ariaSnapshot({ timeout: 3000 }).then(snapshotHead).catch(() => null);
  const heads = async (sel) => {
    const out = [];
    for (const l of (await page.locator(sel).all()).slice(0, 30)) {
      if (!(await l.isVisible().catch(() => false))) continue;
      const s = await l.ariaSnapshot({ timeout: 3000 }).catch(() => null);
      if (s) out.push(snapshotHead(s));
    }
    return out;
  };
  return { focus, dialogs: await heads('[role="dialog"], [role="alertdialog"], dialog[open]'), regions: await heads('[role="region"]') };
}

async function signIn(page) {
  await page.goto(`${FX.web}/login`, { waitUntil: 'domcontentloaded' });
  await page.locator('#email').fill(FX.email);
  await page.locator('#password').fill(FX.password);
  await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 60_000 }), page.locator('button[type="submit"]').click()]);
}

async function settled(page) {
  await page.waitForLoadState('networkidle', { timeout: 20_000 }).catch(() => {});
  await page.waitForFunction(() => document.documentElement.dataset.hydrated === '1', null, { timeout: 30_000 }).catch(() => {});
  await page.waitForFunction(() => !/Loading…|Loading\.\.\./.test(document.querySelector('main')?.innerText ?? document.body.innerText), null, { timeout: 20_000 }).catch(() => {});
}

for (const sc of SCENARIOS) {
  test(sc.id, async ({ page, screenReader: sr }) => {
    test.setTimeout(10 * 60_000);
    // A documentation address per scenario, so the sign-in rate limit counts each apart (the API trusts loopback proxies).
    await page.context().setExtraHTTPHeaders({ 'x-forwarded-for': `198.18.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}` });
    if (!sc.signedOut) await signIn(page);
    await page.goto(`${FX.web}${fixturePath(sc.path, FX)}`, { waitUntil: 'domcontentloaded' });
    await settled(page);
    await sr.navigateToWebContent();
    let n = 0;
    const record = async (s, action, run) => {
      const before = (await sr.spokenPhraseLog()).length;
      await run();
      await sleep(400);
      const phrases = (await sr.spokenPhraseLog()).slice(before);
      const st = await pageState(page);
      n += 1;
      appendFileSync(OUT, `${JSON.stringify({
        scenario: sc.id, step: `${String(n).padStart(2, '0')} ${action}`, action, phrases,
        expectFocus: s.expectFocus === true || s.kind === 'tab', mustSpeak: ['heading', 'landmark', 'next', 'tab', 'focus'].includes(s.kind),
        ...(s.expectHeard ? { expectHeard: s.expectHeard } : {}), url: new URL(page.url()).pathname, ...st,
      })}\n`);
    };
    for (const s of sc.steps) {
      const times = s.times ?? 1;
      if (s.kind === 'heading') for (let i = 0; i < times; i++) await record(s, `next heading ${i + 1}`, () => sr.nextHeading());
      else if (s.kind === 'landmark') for (let i = 0; i < times; i++) await record(s, `next landmark ${i + 1}`, () => sr.nextLandmark());
      else if (s.kind === 'next') for (let i = 0; i < times; i++) await record(s, `next item ${i + 1}`, () => sr.next());
      else if (s.kind === 'tab') for (let i = 0; i < times; i++) await record({ ...s, expectHeard: i === 0 ? s.expectHeard : undefined }, `Tab ${i + 1}`, () => sr.press('Tab'));
      else if (s.kind === 'key') {
        await record(s, s.label ?? s.key, async () => {
          await sr.press(s.key);
          if (s.settle) await page.locator(s.settle).first().waitFor({ state: 'visible', timeout: 30_000 });
          if (s.settleUrlAway) await page.waitForURL((u) => !u.pathname.startsWith(s.settleUrlAway), { timeout: 60_000 });
          await settled(page);
        });
      } else if (s.kind === 'focus') {
        await record(s, `focus ${s.selector}`, () => sr.capture(() => page.locator(s.selector).first().focus()));
      } else if (s.kind === 'type') {
        // Through the page, not the reader, and never recorded: one value is a password.
        if (s.replace) await page.locator(':focus').fill('');
        await page.keyboard.type(fixtureValue(s.value, FX), { delay: 20 });
      } else if (s.kind === 'select') {
        await page.locator(s.selector).first().selectOption(fixtureValue(s.value, FX));
        await settled(page);
      } else if (s.kind === 'wait') {
        await page.locator(s.selector).first().waitFor({ state: 'visible', timeout: 30_000 });
      } else throw new Error(`unknown step kind ${s.kind}`);
    }
  });
}

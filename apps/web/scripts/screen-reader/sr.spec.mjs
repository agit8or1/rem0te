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
import { createRequire } from 'node:module';
import { screenReaderTest as test } from '@guidepup/playwright';
import { macOSActivateId, nvda } from '@guidepup/guidepup';
import { ensureBrowseMode, needsBrowseProbe } from './browse.mjs';
import { SCENARIOS, fixturePath, fixtureValue } from './scenarios.mjs';
import { snapshotHead } from './judge.mjs';

const FX = JSON.parse(readFileSync(process.env.SR_FIXTURE ?? '', 'utf8'));
const OUT = path.join(FX.part, 'steps.jsonl');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Guidepup's own browser → application id map (its navigateToWebContent activates the same id).
const { applicationIdMap } = createRequire(import.meta.url)('@guidepup/playwright/lib/applicationIdMap.js');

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
  // 0.197.2: the click waits for React, as e2e-ui.mjs's does. Before hydration
  // the button is disabled (and before 0.197.2 a click there submitted the
  // form natively and stayed on /login): on the slow macOS runner this was
  // the 60-second waitForURL timeout in runs 49162857674, 49158011639 and
  // 49148310873.
  await page.waitForFunction(() => document.documentElement.dataset.hydrated === '1', null, { timeout: 60_000 });
  await page.locator('#username').fill(FX.email);
  await page.locator('#password').fill(FX.password);
  await Promise.all([page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 60_000 }), page.locator('button[type="submit"]').click()]);
}

// 0.190: whether a key the reader sent reached the page. VoiceOver's press is
// a System Events keystroke to the frontmost application, and on GitHub's
// macOS runner the walk's Tab and Enter never reached Chromium: focus stayed
// where it was, sign-in never submitted and the dialog never opened, and
// every Tab was judged "focus lost" (run 48693872517). The page counts its own
// keydowns in sessionStorage (it survives the sign-in's navigation), so a key
// that did not arrive is known, never guessed from focus.
const KEY_COUNTER = '__srLabKeydowns';
async function keydowns(page) {
  return page.evaluate((k) => Number(sessionStorage.getItem(k) ?? '0'), KEY_COUNTER).catch(() => null);
}
async function waitKeydown(page, before) {
  for (let i = 0; i < 10; i++) {
    const now = await keydowns(page);
    if (now === null || before === null || now > before) return true;
    await sleep(100);
  }
  return false;
}

/**
 * A key through the screen reader, as a person would press it. If the page
 * did not receive it, the browser is brought to the front (page and
 * application) and the reader presses it once more; only if that also does
 * not arrive is it typed into the page by Playwright, and the step says so
 * (`delivery: "page"`). The reader still hears what the key does either way,
 * and the defect checks judge the page exactly as before.
 */
async function pressKey(page, sr, key) {
  let before = await keydowns(page);
  await sr.press(key);
  if (await waitKeydown(page, before)) return 'reader';
  await page.bringToFront().catch(() => {});
  if (process.platform === 'darwin') {
    await macOSActivateId(applicationIdMap.chromium ?? 'com.google.chrome.for.testing').catch(() => {});
    await sleep(300);
  }
  before = await keydowns(page);
  await sr.press(key);
  if (await waitKeydown(page, before)) return 'reader-after-refocus';
  await page.keyboard.press(key);
  return 'page';
}

// Guidepup can leave NVDA in manually selected focus mode, where
// Escape does not restore quick navigation. Only probe on the skip link.
// Count just H, never the modifier or any input entered elsewhere.
async function headingPassedThrough(page, sr) {
  const probe = await page.evaluateHandle(() => {
    const anchor = document.activeElement;
    if (!anchor?.matches('[data-testid="skip-link"]')) throw new Error('Expected focus on the skip link');
    let received = false;
    const detect = (event) => { if (event.code === 'KeyH') received = true; };
    anchor.addEventListener('keydown', detect, true);
    return {
      received: () => received,
      stop: () => anchor.removeEventListener('keydown', detect, true),
    };
  });
  try {
    await sr.previousHeading();
    await sleep(400);
    return await probe.evaluate((p) => p.received());
  } finally {
    await probe.evaluate((p) => p.stop());
    await probe.dispose();
  }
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
    await page.context().addInitScript((k) => {
      addEventListener('keydown', () => { try { sessionStorage.setItem(k, String(Number(sessionStorage.getItem(k) ?? '0') + 1)); } catch { /* storage refused: counted as unknown */ } }, true);
    }, KEY_COUNTER);
    if (!sc.signedOut) await signIn(page);
    await page.goto(`${FX.web}${fixturePath(sc.path, FX)}`, { waitUntil: 'domcontentloaded' });
    await settled(page);
    await sr.navigateToWebContent();
    // NVDA can stay in focus mode after it lands in the menu search.
    // Escape is for the reader itself, so do not retry it in the page.
    if (process.platform === 'win32' && ['device-list', 'device-page', 'alert', 'security-tab'].includes(sc.id)) {
      await sr.press('Escape');
    }
    let n = 0;
    const record = async (s, action, run) => {
      const before = (await sr.spokenPhraseLog()).length;
      const delivery = await run();
      await sleep(400);
      const phrases = (await sr.spokenPhraseLog()).slice(before);
      const st = await pageState(page);
      n += 1;
      appendFileSync(OUT, `${JSON.stringify({
        scenario: sc.id, step: `${String(n).padStart(2, '0')} ${action}`, action, phrases,
        expectFocus: s.expectFocus === true || s.kind === 'tab', mustSpeak: ['heading', 'landmark', 'next', 'tab', 'focus'].includes(s.kind),
        ...(s.expectHeard ? { expectHeard: s.expectHeard } : {}), ...(typeof delivery === 'string' ? { delivery } : {}), url: new URL(page.url()).pathname, ...st,
      })}\n`);
    };
    for (const s of sc.steps) {
      const times = s.times ?? 1;
      if (process.platform === 'win32' && needsBrowseProbe(sc.steps, s)) {
        await ensureBrowseMode(
          () => headingPassedThrough(page, sr),
          () => nvda.perform(nvda.keyboardCommands.toggleBetweenBrowseAndFocusMode),
        );
      }
      if (s.kind === 'heading') for (let i = 0; i < times; i++) await record(s, `next heading ${i + 1}`, () => sr.nextHeading());
      else if (s.kind === 'landmark') for (let i = 0; i < times; i++) await record(s, `next landmark ${i + 1}`, () => sr.nextLandmark());
      else if (s.kind === 'next') for (let i = 0; i < times; i++) await record(s, `next item ${i + 1}`, () => sr.next());
      else if (s.kind === 'tab') for (let i = 0; i < times; i++) await record({ ...s, expectHeard: i === 0 ? s.expectHeard : undefined }, `Tab ${i + 1}`, () => pressKey(page, sr, 'Tab'));
      else if (s.kind === 'key') {
        await record(s, s.label ?? s.key, async () => {
          const delivery = await pressKey(page, sr, s.key);
          if (s.settle) await page.locator(s.settle).first().waitFor({ state: 'visible', timeout: 30_000 });
          if (s.settleUrlAway) await page.waitForURL((u) => !u.pathname.startsWith(s.settleUrlAway), { timeout: 60_000 });
          await settled(page);
          return delivery;
        });
      } else if (s.kind === 'focus') {
        const control = page.locator(s.selector).first();
        // Virtual heading navigation can leave DOM focus on the skip link.
        // Start each keyboard walk with a real focus event, even in that case.
        if (s.selector === '[data-testid="skip-link"]') await control.blur();
        await record(s, `focus ${s.selector}`, () => sr.capture(() => control.focus()));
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

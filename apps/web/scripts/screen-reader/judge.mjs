/**
 * The screen-reader lab's judge (0.159, ux.screen-reader-run). Pure: no
 * import, no clock, no file, no process. It reads what a screen reader said
 * after each step of a walk (the spoken phrases Guidepup captured) and what
 * the page held at that moment (the focused element, every open dialog and
 * every region, as Playwright's accessibility snapshot names them), and
 * decides the clear defects:
 *
 *   - unlabelled: a phrase that is nothing but a control's role and states
 *     ("button", "edit, blank", "combo box", "edit text"): the person hears
 *     that there is a control and not what it is;
 *   - unnamed_dialog / unnamed_region: an open dialog, or a region, with no
 *     accessible name, by the snapshot or by the phrase ("dialog" alone);
 *   - focus_lost: after a keyboard step that should leave focus on
 *     something, focus is on the document (body) or nowhere;
 *   - silent: a keyboard step after which the reader said nothing at all
 *     (counted, and a defect only where the step says it must speak).
 *
 * Anything else it records as an observation, never a failure: a screen
 * reader's wording varies between versions, and the job fails only on what
 * cannot be read any other way.
 */

/** Role words each reader speaks for a control, lower case. */
export const ROLE_WORDS = Object.freeze({
  nvda: ['button', 'toggle button', 'edit', 'combo box', 'check box', 'radio button', 'link', 'tab', 'spin button',
    'list box', 'slider', 'switch', 'menu item', 'graphic', 'clickable', 'tree view item', 'list item'],
  voiceover: ['button', 'toggle button', 'pop up button', 'pop-up button', 'edit text', 'text field', 'search text field',
    'secure edit text', 'combo box', 'checkbox', 'check box', 'radio button', 'link', 'tab', 'stepper', 'incrementor', 'slider',
    'switch', 'menu item', 'image', 'group', 'list box'],
});

/** States and filler both readers add to a control's phrase; they name nothing. */
export const STATE_WORDS = Object.freeze(['blank', 'required', 'invalid entry', 'invalid data', 'has auto complete', 'has autocomplete',
  'selected', 'not selected', 'checked', 'not checked', 'unchecked', 'half checked', 'mixed', 'pressed', 'not pressed', 'collapsed',
  'expanded', 'unavailable', 'dimmed', 'disabled', 'read only', 'focused', 'visited', 'current page', 'clickable', 'submenu',
  'multi line', 'protected', 'focus mode', 'browse mode', 'has popup', 'has pop up',
]);

/** Words that, alone, mean a container with no name. */
const CONTAINER_WORDS = { dialog: ['dialog', 'web dialog', 'alert dialog', 'modal'], region: ['region', 'landmark region'] };

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * A usage hint, not an announcement of the item ("You are currently on a
 * button… To click this button, press Control-Option-Space"). Hints name the
 * role on purpose, so they are never judged.
 */
export function isHint(p) {
  return /^you are currently on\b|\bto (click|select|activate|enter|interact|exit|expand|collapse|open)\b|\bpress (control|enter|space|alt|insert|escape)\b|\bdouble.tap\b|\buse (the )?(up|down|arrow|tab)\b/i.test(String(p ?? ''));
}

/** A phrase reduced to comparable words: lower case, punctuation and digits of positions out. */
export function cleanPhrase(p) {
  return String(p ?? '')
    .toLowerCase()
    .replace(/\u00a0/g, ' ')
    .replace(/\b\d+\s+of\s+\d+\b/g, ' ')
    .replace(/[,.;:()[\]"“”‘’'!?|•–—-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/** What is left of a phrase once every listed word or phrase is taken out (longest first). */
function strip(clean, words) {
  let s = ` ${clean} `;
  for (const w of [...words].sort((a, b) => b.length - a.length)) s = s.replace(new RegExp(` ${esc(w)}(?= )`, 'g'), ' ');
  return s.replace(/\s+/g, ' ').trim();
}

/**
 * Is this phrase a control announced with no name? True only when the phrase
 * holds at least one of the reader's control role words and nothing else but
 * states and filler.
 */
export function unlabelledPhrase(phrase, reader) {
  const roles = ROLE_WORDS[reader];
  if (!roles) throw new Error(`unknown reader ${reader}`);
  const clean = cleanPhrase(phrase);
  if (!clean) return false;
  const hasRole = roles.some((r) => new RegExp(`(^| )${esc(r)}( |$)`).test(clean));
  if (!hasRole) return false;
  return strip(clean, [...roles, ...STATE_WORDS]) === '';
}

/** A phrase that is only a container's role ("dialog", "web dialog", "region"). */
export function unnamedContainerPhrase(phrase) {
  const clean = cleanPhrase(phrase);
  for (const [kind, words] of Object.entries(CONTAINER_WORDS)) {
    if (words.includes(clean)) return kind;
    // "dialog" followed only by states, or VoiceOver's "web dialog, group".
    if (words.some((w) => clean.startsWith(`${w} `)) && strip(clean, [...words, ...STATE_WORDS, 'group']) === '') return kind;
  }
  return null;
}

/**
 * The first line of an element's accessibility snapshot, with a field's value
 * taken off: Playwright prints a text field's value after its name, and the
 * evidence must never hold what was typed (a password field included).
 */
export function snapshotHead(snapshot) {
  const line = String(snapshot ?? '').split('\n')[0];
  return line.replace(/^(\s*- (?:textbox|searchbox|combobox|spinbutton|slider)\b(?: "(?:[^"\\]|\\.)*")?(?: \[[^\]]*\])*)\s*:.*$/, '$1');
}

/**
 * The first line of a Playwright accessibility snapshot ("- dialog \"Name\":",
 * "- region", "- button \"Sign in\"") as { role, name }.
 */
export function parseSnapshotHead(snapshot) {
  const line = String(snapshot ?? '').split('\n').find((l) => l.trim().startsWith('- ')) ?? '';
  const m = line.trim().match(/^- ([a-z]+)(?: "((?:[^"\\]|\\.)*)")?/);
  if (!m) return null;
  return { role: m[1], name: (m[2] ?? '').replace(/\\"/g, '"').trim() };
}

/**
 * Judge one recorded step. A step is
 *   { scenario, step, action, phrases: string[], expectFocus?: boolean, mustSpeak?: boolean,
 *     focus?: { body: boolean, snapshot?: string }, dialogs?: string[], regions?: string[] }
 * where dialogs and regions are the accessibility snapshots of every open
 * dialog and every region on the page. Returns a list of defects, each
 * { kind, scenario, step, detail }.
 */
export function judgeStep(s, reader) {
  const out = [];
  const at = { scenario: s.scenario, step: s.step };
  for (const p of s.phrases ?? []) {
    if (isHint(p)) continue;
    if (unlabelledPhrase(p, reader)) out.push({ kind: 'unlabelled', ...at, detail: `announced only as "${p}"` });
    const c = unnamedContainerPhrase(p);
    if (c) out.push({ kind: c === 'dialog' ? 'unnamed_dialog' : 'unnamed_region', ...at, detail: `announced only as "${p}"` });
  }
  for (const snap of s.dialogs ?? []) {
    const h = parseSnapshotHead(snap);
    if (h && !h.name) out.push({ kind: 'unnamed_dialog', ...at, detail: `an open ${h.role} has no accessible name` });
  }
  for (const snap of s.regions ?? []) {
    const h = parseSnapshotHead(snap);
    if (h && h.role === 'region' && !h.name) out.push({ kind: 'unnamed_region', ...at, detail: 'a region has no accessible name' });
  }
  if (s.expectFocus && (!s.focus || s.focus.body)) out.push({ kind: 'focus_lost', ...at, detail: `after ${s.action} focus is on the document, not a control` });
  if (s.focus && !s.focus.body && s.focus.snapshot) {
    const h = parseSnapshotHead(s.focus.snapshot);
    const CONTROLS = ['button', 'textbox', 'combobox', 'checkbox', 'radio', 'link', 'tab', 'spinbutton', 'switch', 'menuitem', 'slider', 'searchbox', 'listbox', 'option'];
    if (h && CONTROLS.includes(h.role) && !h.name) out.push({ kind: 'unlabelled', ...at, detail: `the focused ${h.role} has no accessible name` });
  }
  // A typed shortcut can be spoken even though browse navigation never ran.
  if (reader === 'nvda' && /^next (heading|landmark) /.test(s.action)
      && parseSnapshotHead(s.focus?.snapshot)?.role === 'searchbox') {
    const key = s.action.startsWith('next heading ') ? 'h' : 'd';
    if ((s.phrases ?? []).some((p) => cleanPhrase(p).toLowerCase().split(/[.,\s]/, 1)[0] === key)) {
      out.push({ kind: 'shortcut_typed', ...at, detail: 'the search field echoed the navigation shortcut' });
    }
  }
  if (s.mustSpeak && !(s.phrases ?? []).some((p) => cleanPhrase(p))) out.push({ kind: 'silent', ...at, detail: `nothing was said after ${s.action}` });
  return dedupe(out);
}

function dedupe(list) {
  const seen = new Set();
  return list.filter((d) => { const k = `${d.kind}|${d.scenario}|${d.step}|${d.detail}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

/**
 * Judge a whole walk. Expectations ({ scenario, step, heard: RegExp source })
 * are observations: whether a phrase the step expects (the sign-in error, a
 * heading) was heard is reported, never failed, because wording differs by
 * reader and version.
 */
export function judgeRun(steps, reader) {
  const defects = steps.flatMap((s) => judgeStep(s, reader));
  const observations = steps.filter((s) => s.expectHeard).map((s) => {
    const re = new RegExp(s.expectHeard, 'i');
    return { scenario: s.scenario, step: s.step, expected: s.expectHeard, heard: (s.phrases ?? []).some((p) => re.test(p)) };
  });
  const scenarios = [...new Set(steps.map((s) => s.scenario))];
  const spoken = steps.reduce((n, s) => n + (s.phrases ?? []).length, 0);
  return { reader, scenarios, steps: steps.length, spoken, defects, observations };
}

const mdCell = (t) => String(t ?? '').replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').slice(0, 300);

/** The job summary: what each step heard, then the defects. */
export function summaryMarkdown(result, steps, meta = {}) {
  const L = [];
  L.push(`## Screen-reader lab: ${meta.readerName ?? result.reader}${meta.version ? ` ${meta.version}` : ''}`);
  L.push('');
  if (meta.os) L.push(`Ran on ${meta.os}${meta.browser ? `, ${meta.browser}` : ''}.`);
  L.push(`${result.scenarios.length} scenarios, ${result.steps} steps, ${result.spoken} spoken phrases, **${result.defects.length} defect${result.defects.length === 1 ? '' : 's'}**.`);
  // 0.190: a key the reader pressed that never reached the browser was typed
  // into the page instead; the evidence says how many, and which.
  const viaPage = steps.filter((x) => x.delivery === 'page');
  if (viaPage.length) L.push(`${viaPage.length} key${viaPage.length === 1 ? '' : 's'} did not reach the browser from the screen reader and ${viaPage.length === 1 ? 'was' : 'were'} pressed in the page instead: ${viaPage.map((x) => `${x.scenario} ${x.step}`).join(', ')}.`);
  L.push('');
  if (result.defects.length) {
    L.push('### Defects');
    L.push('');
    L.push('| Scenario | Step | Kind | Detail |');
    L.push('|---|---|---|---|');
    for (const d of result.defects) L.push(`| ${mdCell(d.scenario)} | ${mdCell(d.step)} | ${d.kind} | ${mdCell(d.detail)} |`);
    L.push('');
  }
  if (result.observations.length) {
    L.push('### Expected phrases (observations, never failed)');
    L.push('');
    L.push('| Scenario | Step | Expected | Heard |');
    L.push('|---|---|---|---|');
    for (const o of result.observations) L.push(`| ${mdCell(o.scenario)} | ${mdCell(o.step)} | \`${mdCell(o.expected)}\` | ${o.heard ? 'yes' : 'no'} |`);
    L.push('');
  }
  L.push('### What was announced');
  L.push('');
  for (const sc of result.scenarios) {
    L.push(`<details><summary>${mdCell(sc)}</summary>`);
    L.push('');
    L.push('| Step | Action | Announced |');
    L.push('|---|---|---|');
    for (const s of steps.filter((x) => x.scenario === sc)) L.push(`| ${mdCell(s.step)} | ${mdCell(s.action)} | ${mdCell((s.phrases ?? []).join(' ⏵ ')) || '*(nothing)*'} |`);
    L.push('');
    L.push('</details>');
    L.push('');
  }
  return L.join('\n');
}

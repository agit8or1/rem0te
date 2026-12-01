#!/usr/bin/env node
// One shared task poll (0.108, UX P1-16): apps/web/lib/task-poll.ts.
//
//   node apps/web/scripts/unit-task-poll.mjs
//
// The module is pure, so it is transpiled with the workspace's TypeScript and
// run as it is. Covered: a view polls fast only for a moving task someone
// else (or nobody) started; your own moving tasks are left to the watcher's
// 5 s poll, with the view at 15 s for the stages in between; nothing moving
// is the server's own pace; a scheduled task is not moving; no list or no
// user falls back safely; and the watcher, the device's tasks and the Tasks
// page are wired to it.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const WEB = join(here, '..');
const require = createRequire(join(WEB, 'package.json'));
const ts = require('typescript');
const src = readFileSync(join(WEB, 'lib', 'task-poll.ts'), 'utf8');
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2021 } }).outputText;
if (/\brequire\s*\(/.test(js)) throw new Error('lib/task-poll.ts imports a module: it must stay pure');
if (/Date\.now|new Date|fetch\(/.test(src)) throw new Error('lib/task-poll.ts reads a clock or makes a request');
const mod = { exports: {} };
new Function('module', 'exports', js)(mod, mod.exports);
const { viewPollMs, pulseOf, OWN_TASKS_VIEW_MS } = mod.exports;

let pass = 0, fail = 0;
const check = (name, ok, detail = '') => { if (ok) pass++; else { fail++; console.log(`✗ ${name}${detail ? `: ${detail}` : ''}`); } };

const FAST = 5_000, SLOW = 60_000;
const t = (requestedById, state = 'running', inFlight = true) => ({ requestedById, state, inFlight });
const list = (pollMs, ...tasks) => ({ pollMs, tasks });

check('the view slows to 15 s for the viewer\'s own moving tasks', OWN_TASKS_VIEW_MS === 15_000);
check('someone else\'s moving task: the server\'s fast pace', viewPollMs(list(FAST, t('other')), 'me', SLOW) === FAST);
check('one of yours and one of theirs: still fast', viewPollMs(list(FAST, t('me'), t('other')), 'me', SLOW) === FAST);
check('a task with no requester: fast (the watcher does not cover it)', viewPollMs(list(FAST, t(null)), 'me', SLOW) === FAST);
check('only your own moving tasks: 15 s, not 5 s', viewPollMs(list(FAST, t('me'), t('me', 'queued')), 'me', SLOW) === OWN_TASKS_VIEW_MS);
check('only your own, server slower than 15 s: the server\'s pace', viewPollMs(list(SLOW, t('me')), 'me', SLOW) === SLOW);
check('nothing moving: the server\'s pace', viewPollMs(list(15_000, t('other', 'succeeded', false)), 'me', SLOW) === 15_000);
check('a scheduled task is not moving', viewPollMs(list(15_000, t('other', 'scheduled')), 'me', SLOW) === 15_000);
check('no answer yet: the fallback', viewPollMs(undefined, 'me', SLOW) === SLOW);
check('no signed-in user known: the server\'s pace, never slower', viewPollMs(list(FAST, t('me')), undefined, SLOW) === FAST);

check('the pulse moves when the in-flight count moves', pulseOf({ inFlight: 2, running: 1 }) !== pulseOf({ inFlight: 1, running: 1 }));
check('the pulse moves when the running count moves', pulseOf({ inFlight: 2, running: 1 }) !== pulseOf({ inFlight: 2, running: 2 }));
check('the same counts are the same pulse', pulseOf({ inFlight: 2, running: 1 }) === pulseOf({ inFlight: 2, running: 1 }));
check('no answer is no pulse', pulseOf(undefined) === null);

const read = (p) => readFileSync(join(WEB, p), 'utf8');
const watcher = read('components/tasks/task-watcher.tsx');
check('the watcher refreshes the views when its pulse moves', /pulseOf\(data\)/.test(watcher) && /let any = was !== pulse\.current;/.test(watcher));
check('the watcher still polls only a visible tab', /refetchIntervalInBackground: false/.test(watcher));
check('the device\'s tasks use the shared rule', /viewPollMs\(/.test(read('components/tasks/device-tasks.tsx')));
check('the Tasks page uses the shared rule', /viewPollMs\(/.test(read('app/(app)/automation/tasks/page.tsx')));
for (const p of ['components/tasks/device-tasks.tsx', 'app/(app)/automation/tasks/page.tsx']) {
  check(`${p} never polls in a hidden tab`, !/refetchIntervalInBackground: true/.test(read(p)));
}

console.log(`unit-task-poll: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

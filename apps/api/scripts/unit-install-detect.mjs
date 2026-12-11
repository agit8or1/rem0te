#!/usr/bin/env node
// Tests for install detection (0.172, §162, ai.install-detection), run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-install-detect.mjs
//
// Covered: the signature list is closed, versioned and specific (no generic
// setup.exe); matching is exact and deterministic (a name equal to a
// signature's, or a program name followed by a space), never a substring;
// a stale process snapshot is not current; the device's own text never
// comes back; the module is pure; and the service: off by default, off
// reads nothing about the device, on and off are a Platform Admin's, on asks
// ai.installdetect, the audit row and the conditional write go together,
// and nothing calls an AI provider or writes to a device. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const S = dist('install-detect', 'signatures.js');
const { InstallDetectService } = dist('install-detect', 'install-detect.service.js');
const { CONFIRM_KEYS, CONFIRM_CATALOG } = dist('security-controls', 'confirm-catalog.js');
const { setConfirmPolicy } = dist('security-controls', 'review.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const thrown = async (fn) => { try { await fn(); return null; } catch (e) { return e; } };
const codeOf = (e) => e?.getResponse?.()?.code ?? null;
const statusOf = (e) => e?.getStatus?.() ?? null;
const NOW = Date.parse('2026-12-10T12:00:00Z');
const H = 3_600_000;

// ── The list ────────────────────────────────────────────────────────────────
check('versioned', Number.isInteger(S.SIGNATURES_VERSION) && S.SIGNATURES_VERSION >= 1);
check('ids are unique and shaped', new Set(S.SIGNATURES.map((s) => s.id)).size === S.SIGNATURES.length && S.SIGNATURES.every((s) => /^[a-z]+\.[a-z0-9-]+$/.test(s.id)));
check('every category is listed', S.SIGNATURES.every((s) => S.CATEGORIES.includes(s.category)));
check('names are lower case', S.SIGNATURES.every((s) => [...s.processes, ...s.programs].every((n) => n === n.toLowerCase() && n.trim() === n && n.length > 2)));
check('no generic installer name that says nothing', !S.SIGNATURES.some((s) => s.processes.some((p) => /^(setup|install|installer|update|uninstall)\.exe$/.test(p))));
check('no RustDesk or Rem0te: they are ours', !j(S.SIGNATURES).toLowerCase().includes('rustdesk') && !j(S.SIGNATURES).toLowerCase().includes('rem0te'));

// ── Matching ───────────────────────────────────────────────────────────────
const det = (input) => S.detectInstallActivity({ processes: null, software: null, changes: [], ...input }, NOW);
{
  const o = det({ processes: { names: ['explorer.exe', 'MSIEXEC.EXE', 'AnyDesk.exe'], at: NOW - H } });
  check('a process name matches exactly, any case', j(o.map((x) => x.signatureId)) === j(['win.msiexec', 'ra.anydesk']), j(o));
  check('from the process snapshot, current within a day', o.every((x) => x.source === 'process_snapshot' && x.current === true));
  check('the device\'s own text never comes back', !j(o).includes('MSIEXEC.EXE') && !j(o).includes('AnyDesk.exe'));
  check('no substring match', det({ processes: { names: ['notmsiexec.exe', 'msiexec.exe.bak', 'anydes', 'notmsiexec', 'msiexec.ex', 'anydesk.exe.exe'], at: NOW } }).length === 0);
  // 0.181: Windows reports a process without its extension (Get-Process's
  // ProcessName), and that is what the agent's snapshot stores.
  const win = det({ processes: { names: ['msiexec', 'winget', 'tvnserver', 'ScreenConnect.ClientService', 'TiWorker'], at: NOW - H } });
  check('Windows\' own process names, without .exe, match', j(win.map((x) => x.signatureId)) === j(['win.msiexec', 'win.winget', 'win.trustedinstaller', 'ra.screenconnect', 'ra.tightvnc']), j(win.map((x) => x.signatureId)));
  check('an empty name adds nothing', det({ processes: { names: ['', '   ', '.exe'], at: NOW } }).length === 0);
  const stale = det({ processes: { names: ['msiexec.exe'], at: NOW - 30 * H } });
  check('an old snapshot is not current', stale.length === 1 && stale[0].current === false);
  const noTime = det({ processes: { names: ['msiexec.exe'], at: null } });
  check('no time: not current', noTime[0].current === false && noTime[0].seenAt === null);
}
{
  const o = det({ software: { names: ['TeamViewer 15', 'TeamViewerish', 'Microsoft Edge', 'ScreenConnect Client (abc123)'], at: NOW } });
  check('a program name equal or followed by a space', j(o.map((x) => x.signatureId)) === j(['ra.teamviewer', 'ra.screenconnect']), j(o));
  check('from the inventory', o.every((x) => x.source === 'software_inventory'));
  const c = det({ software: { names: ['AnyDesk'], at: NOW }, changes: [{ subject: 'AnyDesk', at: NOW - 2 * H }, { subject: 'AnyDesk', at: NOW - 5 * H }] });
  check('a recent addition wins over the inventory, the newest one', c.length === 1 && c[0].source === 'software_change' && c[0].seenAt === new Date(NOW - 2 * H).toISOString());
  check('every observation is a suggestion in words', [...o, ...c].every((x) => typeof x.suggestion === 'string' && x.suggestion.length > 20));
  check('remote access suggestions say nothing is removed', c[0].suggestion.includes('does not remove'));
}
{
  const many = det({ processes: { names: S.SIGNATURES.flatMap((s) => s.processes), at: NOW }, software: { names: S.SIGNATURES.flatMap((s) => s.programs), at: NOW } });
  check('bounded', many.length <= S.MAX_OBSERVATIONS);
  check('deterministic: the same input, the same answer', j(many) === j(det({ processes: { names: S.SIGNATURES.flatMap((s) => s.processes).reverse(), at: NOW }, software: { names: S.SIGNATURES.flatMap((s) => s.programs).reverse(), at: NOW } })));
  check('nothing in, nothing out', det({}).length === 0);
}

// ── Purity ─────────────────────────────────────────────────────────────────
{
  const src = readFileSync(join(here, '..', 'src', 'install-detect', 'signatures.ts'), 'utf8');
  check('signatures.ts imports nothing and reads no clock', !/^import\b/m.test(src) && !/Date\.now\(|new Date\(\)/.test(src));
  const svc = readFileSync(join(here, '..', 'src', 'install-detect', 'install-detect.service.ts'), 'utf8');
  check('no AI provider, no HTTP, no process', !/ai\/client|safePost|safeGet|fetch\(|child_process|spawn|exec\(/.test(svc));
  check('nothing reaches a device or a policy', !/createPlan|ActionsService|diagnosticRun\.create|endpointCommand|policy\./.test(svc));
  check('the only writes are the setting and its audit row',
    [...svc.matchAll(/\.(\w+)\.(create|createMany|update|updateMany|upsert|delete|deleteMany)\(/g)].map((m) => `${m[1]}.${m[2]}`).sort().join() === 'activityLog.create,installDetectSetting.updateMany');
}

// ── The confirmation key ──────────────────────────────────────────────────
check('ai.installdetect is a catalog key, default off', CONFIRM_KEYS.includes('ai.installdetect') && CONFIRM_CATALOG.find((k) => k.key === 'ai.installdetect').default === 'off');

// ── The service ───────────────────────────────────────────────────────────
const state = { row: { id: 'global', enabled: false, updatedAt: new Date(NOW), updatedById: null }, audits: [], reads: [] };
const prisma = {
  installDetectSetting: {
    findUnique: async () => ({ ...state.row }),
    updateMany: async ({ where, data }) => { if (where.enabled !== state.row.enabled) return { count: 0 }; Object.assign(state.row, data); return { count: 1 }; },
  },
  activityLog: { create: async ({ data }) => { state.audits.push(data); } },
  diagnosticRun: { findFirst: async () => { state.reads.push('diagnosticRun'); return { completedAt: new Date(NOW - H), result: { processes: [{ name: 'msiexec.exe' }] } }; } },
  endpointInventory: { findUnique: async () => { state.reads.push('endpointInventory'); return { software: [{ name: 'AnyDesk' }], collectedAt: new Date(NOW) }; } },
  endpointChange: { findMany: async () => { state.reads.push('endpointChange'); return []; } },
};
prisma.$transaction = async (fn) => fn(prisma);
const audit = { entry: (x) => x };
const acl = { assertCapability: () => {}, assertEndpointInScope: async () => ({ id: 'ep' }) };
const svc = new InstallDetectService(prisma, audit, acl);
const PA = { userId: 'u-admin', isPlatformAdmin: true, tenantId: 't', ip: '127.0.0.1' };
const BO = { userId: 'u-owner', isPlatformAdmin: false, roleType: 'BUSINESS_OWNER' };
{
  const off = await svc.forDevice(PA, 'ep-aaaaaaaa', new Date(NOW));
  check('off by default: no observations, and nothing about the device is read', off.enabled === false && off.observations.length === 0 && state.reads.length === 0);
  check('the settings are a Platform Admin\'s', statusOf(await thrown(() => svc.settings(BO))) === 403 && statusOf(await thrown(() => svc.setEnabled(BO, { enabled: true }, 'password'))) === 403);
  check('an API key is refused', await thrown(() => svc.setEnabled({ ...PA, machine: { keyId: 'k' } }, { enabled: true }, 'passkey')) !== null);
  setConfirmPolicy([{ key: 'ai.installdetect', value: 'ask' }]);
  check('switching on asks ai.installdetect', codeOf(await thrown(() => svc.setEnabled(PA, { enabled: true }, null))) !== null && state.row.enabled === false && state.audits.length === 0);
  check('a malformed body: 400', statusOf(await thrown(() => svc.setEnabled(PA, { enabled: 'yes' }, 'password'))) === 400);
  const on = await svc.setEnabled(PA, { enabled: true }, 'password');
  check('switched on, audited with before and after', on.enabled === true && state.audits.length === 1 && state.audits[0].action === 'INSTALL_DETECT_CHANGED' && j(state.audits[0].meta) === j({ before: false, after: true, signaturesVersion: S.SIGNATURES_VERSION }));
  check('the view says signatures, not AI', on.method === 'signatures' && on.ai === false && on.signatures.length === S.SIGNATURES.length);
  const seen = await svc.forDevice(PA, 'ep-aaaaaaaa', new Date(NOW));
  check('on: observations from the stored snapshot and inventory', seen.enabled === true && j(seen.observations.map((o) => o.signatureId)) === j(['win.msiexec', 'ra.anydesk']));
  check('the same value again writes nothing', (await svc.setEnabled(PA, { enabled: true }, 'password')).enabled === true && state.audits.length === 1);
  const off2 = await svc.setEnabled(PA, { enabled: false }, null);
  check('switching off never asks, and is audited', off2.enabled === false && state.audits.length === 2 && state.audits[1].meta.after === false);
  const real = prisma.installDetectSetting.updateMany;
  prisma.installDetectSetting.updateMany = async () => ({ count: 0 }); // someone else changed it after the read
  const race = await thrown(() => svc.setEnabled(PA, { enabled: true }, 'password'));
  prisma.installDetectSetting.updateMany = real;
  check('a write that lost a race is refused (409), nothing audited', statusOf(race) === 409 && codeOf(race) === 'INSTALL_DETECT_CHANGED' && state.audits.length === 2);
  setConfirmPolicy([]);
}

console.log(`install detection: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);

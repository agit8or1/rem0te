#!/usr/bin/env node
/**
 * Unit: the update-trust mode is a choice (0.193, daily audit 2026-12-12,
 * item 1), and Legacy allowed is retired (0.202, §194,
 * sec.standard-agent-portal-trust): a stored legacy_allowed becomes
 * signed_only once, audited once; nobody can set it; a standard agent's
 * heartbeat gate never passes outside the test switch; and the last word on
 * a standard agent's heartbeat answer (standardAgentHandout) carries no
 * update, no rotation, and a reinstall only as its migration.
 *
 * UpdateTrustService.mode() from dist, against an in-memory PlatformSettings
 * row and a temporary repository directory (only root.json and
 * timestamp.json, which is all isConfigured() reads). No database.
 *
 *   cd apps/api && npx nest build && node scripts/unit-update-trust-default.mjs
 */
import { createRequire } from 'node:module';
import { mkdirSync, mkdtempSync, realpathSync, renameSync, symlinkSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { UpdateTrustService } = require(join(here, '..', 'dist', 'update-trust', 'update-trust.service.js'));
const SA = require(join(here, '..', 'dist', 'update-trust', 'standard-agent.js'));
// The test switch is off unless a section turns it on.
delete process.env.LEGACY_AGENT_CODE_TEST;
const testSwitch = (on) => { if (on) { process.env.NODE_ENV = 'test'; process.env.LEGACY_AGENT_CODE_TEST = 'on'; } else delete process.env.LEGACY_AGENT_CODE_TEST; };

let pass = 0, fail = 0;
const check = (n, c, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const j = JSON.stringify;

/** A PlatformSettings singleton in memory, with the two calls mode() makes. */
function fakes(row) {
  const st = { row: row === undefined ? null : row, writes: 0, creates: 0, audits: [], createFails: false };
  const prisma = {
    platformSettings: {
      findUnique: async () => (st.row ? { updateTrustMode: st.row.updateTrustMode ?? null, legacyPortalMigration: !!st.row.legacyPortalMigration, legacyRetiredAt: st.row.legacyRetiredAt ?? null } : null),
      updateMany: async ({ where, data }) => {
        st.writes++;
        if (!st.row || where.id !== 'singleton' || st.row.updateTrustMode !== where.updateTrustMode) return { count: 0 };
        Object.assign(st.row, data);
        return { count: 1 };
      },
      create: async ({ data }) => {
        st.creates++;
        if (st.createFails || st.row) throw new Error('unique');
        st.row = { legacyPortalMigration: false, ...data };
        return st.row;
      },
    },
  };
  const audit = { log: async (e) => { st.audits.push(e); }, logOrFail: async (e) => { if (st.auditFails) throw new Error('audit down'); st.audits.push(e); } };
  return { st, svc: new UpdateTrustService(prisma, audit, null) };
}

const dir = mkdtempSync(join(tmpdir(), 'rem0te-trust-default-'));
mkdirSync(join(dir, 'metadata'), { recursive: true });
writeFileSync(join(dir, 'metadata', 'root.json'), '{}');
writeFileSync(join(dir, 'metadata', 'timestamp.json'), '{}');
const prev = process.env.UPDATE_REPO_DIR;
const configured = (on) => { process.env.UPDATE_REPO_DIR = on ? dir : ''; };

try {
  {
    configured(true);
    const { svc } = fakes();
    const root = join(realpathSync(dir), 'targets');
    const sibling = join(dir, 'targets-old');
    mkdirSync(join(root, 'windows'), { recursive: true });
    mkdirSync(sibling);
    writeFileSync(join(root, 'windows', 'agent.exe'), 'fixture');
    writeFileSync(join(sibling, 'agent.exe'), 'outside');
    const download = svc.targetDownload(['windows', 'agent.exe']);
    check('public downloads use a fixed root and a relative canonical name',
      download.root === root && download.name === join('windows', 'agent.exe'));
    check('internal artifact reads retain the absolute path',
      svc.targetPath(['windows', 'agent.exe']) === join(root, 'windows', 'agent.exe'));
    const refused = (segments) => {
      try { svc.targetDownload(segments); } catch (e) { return e.getStatus?.() === 404; }
      return false;
    };
    check('reject missing, non-file, malformed and over-depth targets',
      [[], ['windows'], ['missing'], ['..', 'agent.exe'], ['windows/agent.exe'],
        ['windows', 'agent.exe%00'], Array(6).fill('a')].every(refused));
    // The Windows runner may not grant symbolic link privileges.
    if (process.platform !== 'win32') {
      symlinkSync(join(root, 'windows', 'agent.exe'), join(root, 'alias'));
      check('an internal alias resolves to the same canonical relative name',
        svc.targetDownload(['alias']).name === download.name);
      symlinkSync(join(sibling, 'agent.exe'), join(root, 'outside'));
      check('a sibling sharing the targets prefix is outside', refused(['outside']));
      writeFileSync(join(root, '.hidden'), 'private fixture');
      symlinkSync(join(root, '.hidden'), join(root, 'hidden'));
      check('an alias cannot expose a name outside the allowed alphabet', refused(['hidden']));
      renameSync(root, join(dir, 'saved-targets'));
      symlinkSync(sibling, root, 'dir');
      check('redirecting the targets directory itself is refused', refused(['agent.exe']));
    }
  }

  console.log('\nA chosen signed_only is kept');
  {
    configured(true);
    const { st, svc } = fakes({ updateTrustMode: 'signed_only' });
    const r = await svc.mode();
    check('signed_only, chosen: kept as chosen, nothing written, not retired', r.mode === 'signed_only' && r.modeSource === 'chosen' && r.legacyRetired === false && st.writes === 0 && st.audits.length === 0, j(r));
  }

  console.log('\n0.199 (§194): a stored legacy_allowed is retired, once, audited once');
  for (const repo of [true, false]) {
    configured(repo);
    const { st, svc } = fakes({ updateTrustMode: 'legacy_allowed', legacyPortalMigration: true });
    const r = await svc.mode();
    check(`${repo ? 'with' : 'without'} a repository: read as signed_only, retired, portal migration off`, r.mode === 'signed_only' && r.legacyRetired === true && r.legacyPortalMigration === false, j(r));
    check('stored: signed_only, portal migration off, legacyRetiredAt stamped (one conditional write from legacy_allowed)', st.row.updateTrustMode === 'signed_only' && st.row.legacyPortalMigration === false && st.row.legacyRetiredAt instanceof Date && st.writes === 1, j(st.row));
    const a = st.audits[0];
    check('audited once: PLATFORM_SETTINGS_UPDATED, no actor, reason legacy_allowed_retired, before and after', st.audits.length === 1 && a.action === 'PLATFORM_SETTINGS_UPDATED' && a.resource === 'update_trust' && a.actorId === undefined
      && a.meta?.reason === 'legacy_allowed_retired' && a.meta?.before?.mode === 'legacy_allowed' && a.meta?.before?.legacyPortalMigration === true && a.meta?.after?.mode === 'signed_only' && a.meta?.after?.legacyPortalMigration === false, j(st.audits));
    const again = await svc.mode();
    check('read again: signed_only, retired, nothing more written or audited', again.mode === 'signed_only' && again.legacyRetired === true && st.writes === 1 && st.audits.length === 1, j(again));
    check('the heartbeat gate: retired (its own migration only)', (await svc.gateForHeartbeat('legacy')) === 'retired');
  }
  {
    configured(true);
    const { st, svc } = fakes({ updateTrustMode: 'legacy_allowed' });
    const [a, b, c] = await Promise.all([svc.mode(), svc.mode(), svc.mode()]);
    check('three racing reads: all signed_only and retired, one audit row', [a, b, c].every((x) => x.mode === 'signed_only' && x.legacyRetired) && st.audits.length === 1, j({ a, n: st.audits.length }));
  }
  {
    configured(true);
    const { st, svc } = fakes({ updateTrustMode: 'legacy_allowed' });
    st.auditFails = true;
    const r = await svc.mode();
    check('the audit write failing does not undo the tightening', r.mode === 'signed_only' && st.row.updateTrustMode === 'signed_only', j(r));
  }

  console.log('\nThe test switch (NODE_ENV=test and LEGACY_AGENT_CODE_TEST=on exactly) keeps 0.193\'s behaviour');
  {
    configured(true);
    const prevEnv = process.env.NODE_ENV;
    testSwitch(true);
    const { st, svc } = fakes({ updateTrustMode: 'legacy_allowed' });
    const r = await svc.mode();
    check('legacy_allowed kept as chosen, nothing written', r.mode === 'legacy_allowed' && r.modeSource === 'chosen' && st.writes === 0 && st.audits.length === 0, j(r));
    check('the heartbeat gate passes a legacy agent', (await svc.gateForHeartbeat('legacy')) === 'pass');
    process.env.LEGACY_AGENT_CODE_TEST = 'yes';
    check('any other value: not the switch', SA.legacyCodeForTests() === false);
    process.env.LEGACY_AGENT_CODE_TEST = 'on'; process.env.NODE_ENV = 'production';
    check('NODE_ENV production: not the switch', SA.legacyCodeForTests() === false);
    testSwitch(false);
    if (prevEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prevEnv;
  }

  console.log('\nNobody chose, no signed repository');
  {
    configured(false);
    for (const [label, row] of [['no row', undefined], ['NULL', { updateTrustMode: null }], ['an unknown value', { updateTrustMode: 'everything' }]]) {
      const { st, svc } = fakes(row);
      const r = await svc.mode();
      check(`${label}: legacy_allowed, labelled unsigned, nothing written`, r.mode === 'legacy_allowed' && r.modeSource === 'unsigned' && st.writes === 0 && st.creates === 0 && st.audits.length === 0, j(r));
      check(`${label}: 0.202: the heartbeat gate withholds from a legacy agent (its installer is served only to a person who runs it)`, (await svc.gateForHeartbeat('legacy')) === 'withhold');
    }
  }

  console.log('\nNobody chose, a signed repository configured');
  {
    configured(true);
    {
      const { st, svc } = fakes({ updateTrustMode: null });
      const r = await svc.mode();
      check('NULL: signed_only', r.mode === 'signed_only' && r.modeSource === 'chosen', j(r));
      check('recorded by one conditional write from NULL', st.row.updateTrustMode === 'signed_only' && st.writes === 1, j(st.row));
      const a = st.audits[0];
      check('audited once, with no actor, its reason and before/after', st.audits.length === 1 && a.actorId === undefined && a.action === 'PLATFORM_SETTINGS_UPDATED' && a.resource === 'update_trust'
        && a.meta?.reason === 'signing_configured_default' && a.meta?.before === null && a.meta?.after?.mode === 'signed_only', j(st.audits));
      const again = await svc.mode();
      check('read again: chosen signed_only, nothing more written', again.mode === 'signed_only' && st.writes === 1 && st.audits.length === 1, j(again));
      check('the heartbeat gate withholds from a legacy agent', (await svc.gateForHeartbeat('legacy')) === 'withhold');
      check('a signed agent still passes', (await svc.gateForHeartbeat('signed')) === 'pass');
      configured(false);
      const gone = await svc.mode();
      check('the repository going missing afterwards does not reopen the legacy path', gone.mode === 'signed_only' && gone.modeSource === 'chosen', j(gone));
      configured(true);
    }
    {
      const { st, svc } = fakes(undefined);
      const r = await svc.mode();
      check('no row: created as signed_only and audited once', r.mode === 'signed_only' && st.creates === 1 && st.row?.updateTrustMode === 'signed_only' && st.audits.length === 1, j({ r, st: st.row }));
    }
    {
      const { st, svc } = fakes(undefined);
      st.createFails = true;
      const r = await svc.mode();
      check('no row, and another request created it first: signed_only, no audit row of its own', r.mode === 'signed_only' && st.audits.length === 0, j(r));
    }
    {
      // Two reads racing: both see NULL; the conditional write lets one record.
      const { st, svc } = fakes({ updateTrustMode: null });
      const [a, b] = await Promise.all([svc.mode(), svc.mode()]);
      check('two racing reads: both signed_only, one write lands, one audit row', a.mode === 'signed_only' && b.mode === 'signed_only' && st.audits.length === 1, j({ a, b, n: st.audits.length }));
    }
    {
      const { st, svc } = fakes({ updateTrustMode: 'everything' });
      const r = await svc.mode();
      check('an unknown stored value is not a choice: the update from it does not match NULL, so it reads signed_only without recording', r.mode === 'signed_only' && st.audits.length === 0, j({ r, n: st.audits.length }));
    }
  }

  console.log('\n0.199 (§194): nobody sets legacy_allowed; portal migration is still a reviewed widening');
  {
    configured(true);
    for (const sw of [false, true]) {
      const prevEnv = process.env.NODE_ENV;
      testSwitch(sw);
      const requests = [];
      const { st, svc } = fakes({ updateTrustMode: null });
      svc.trust = { request: async (_a, p) => { requests.push(p); return { pendingReview: true }; } };
      let err = null;
      try { await svc.setMode({ userId: 'u1' }, { mode: 'legacy_allowed', legacyPortalMigration: false }); } catch (e) { err = e; }
      check(`→ legacy_allowed${sw ? ' (even under the test switch)' : ''}: refused LEGACY_ALLOWED_RETIRED, no review requested, nothing written`,
        err?.getResponse?.()?.code === 'LEGACY_ALLOWED_RETIRED' && requests.length === 0 && st.row.updateTrustMode !== 'legacy_allowed', j({ e: err?.getResponse?.(), requests, row: st.row }));
      testSwitch(false);
      if (prevEnv === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prevEnv;
    }
    const requests = [];
    const { svc } = fakes({ updateTrustMode: 'signed_only' });
    svc.trust = { request: async (_a, p) => { requests.push(p); return { pendingReview: true }; } };
    const r = await svc.setMode({ userId: 'u1' }, { mode: 'signed_only', legacyPortalMigration: true });
    check('turning portal migration on: sent to an independent reviewer', r.pendingReview === true && requests.length === 1 && requests[0].widening.some((w) => /migration script/.test(w)), j(requests));
  }

  console.log('\n0.199 (§194): the gate and the last word on a standard agent\'s answer (standard-agent.ts)');
  {
    const g = (o) => SA.standardAgentGate({ mode: 'signed_only', legacyPortalMigration: false, legacyRetired: false, signedAgentPublished: true, testSwitch: false, ...o });
    check('signed_only: withhold', g({}) === 'withhold');
    check('signed_only + portal migration + a published agent: migrate', g({ legacyPortalMigration: true }) === 'migrate');
    check('portal migration with nothing published: withhold', g({ legacyPortalMigration: true, signedAgentPublished: false }) === 'withhold');
    check('retired: retired', g({ legacyRetired: true }) === 'retired');
    check('legacy_allowed without the switch (an unsigned server): withhold', g({ mode: 'legacy_allowed' }) === 'withhold');
    check('legacy_allowed with the switch: pass', g({ mode: 'legacy_allowed', testSwitch: true }) === 'pass');
    check('signed_only with the switch: still withhold', g({ testSwitch: true }) === 'withhold');
    const out = { updateRustdesk: { targetVersion: '1.4.5' }, reinstallAgent: { targetVersion: '0.199.0', nonce: 'mig_x' }, rotate: { password: 'p', sha256: 's' } };
    const h = (gate, o = out, nonce = 'mig_x') => SA.standardAgentHandout(gate, o, nonce);
    check('pass: unchanged', JSON.stringify(h('pass')) === JSON.stringify(out));
    for (const gate of ['withhold', 'retired', 'migrate']) {
      const r = h(gate);
      check(`${gate}: no RustDesk update and no rotation`, r.updateRustdesk === null && r.rotate === null, j(r));
    }
    check('withhold: not even a migration nonce', h('withhold').reinstallAgent === null);
    check('retired: its own migration nonce goes out', h('retired').reinstallAgent?.nonce === 'mig_x');
    check('retired: a reinstall that is not its migration (a rollout nonce, an operator, an automatic update) is dropped',
      h('retired', { ...out, reinstallAgent: { targetVersion: 'v', nonce: 'rollout_nonce_123456' } }).reinstallAgent === null
        && h('retired', { ...out, reinstallAgent: { targetVersion: 'v' } }).reinstallAgent === null
        && h('retired', out, null).reinstallAgent === null);
    check('migrate: the portal-migration flag (no nonce) and its own migration go out; another nonce does not',
      h('migrate', { ...out, reinstallAgent: { targetVersion: 'v' } }).reinstallAgent !== null && h('migrate').reinstallAgent !== null
        && h('migrate', { ...out, reinstallAgent: { targetVersion: 'v', nonce: 'rollout_nonce_123456' } }).reinstallAgent === null);
    const ref = SA.standardAgentRefusal('Rotating the password from the console');
    check('the console refusal: STANDARD_AGENT_READ_ONLY, naming the migration', ref.code === 'STANDARD_AGENT_READ_ONLY' && /migrat/.test(ref.message));
  }
} finally {
  if (prev === undefined) delete process.env.UPDATE_REPO_DIR; else process.env.UPDATE_REPO_DIR = prev;
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

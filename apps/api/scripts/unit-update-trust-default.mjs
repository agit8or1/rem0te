#!/usr/bin/env node
/**
 * Unit: the update-trust mode is a choice (0.193, daily audit 2026-12-12,
 * item 1).
 *
 * UpdateTrustService.mode() from dist, against an in-memory PlatformSettings
 * row and a temporary repository directory (only root.json and
 * timestamp.json, which is all isConfigured() reads). No database.
 *
 *   cd apps/api && npx nest build && node scripts/unit-update-trust-default.mjs
 */
import { createRequire } from 'node:module';
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { UpdateTrustService } = require(join(here, '..', 'dist', 'update-trust', 'update-trust.service.js'));

let pass = 0, fail = 0;
const check = (n, c, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const j = JSON.stringify;

/** A PlatformSettings singleton in memory, with the two calls mode() makes. */
function fakes(row) {
  const st = { row: row === undefined ? null : row, writes: 0, creates: 0, audits: [], createFails: false };
  const prisma = {
    platformSettings: {
      findUnique: async () => (st.row ? { updateTrustMode: st.row.updateTrustMode ?? null, legacyPortalMigration: !!st.row.legacyPortalMigration } : null),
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
  const audit = { log: async (e) => { st.audits.push(e); } };
  return { st, svc: new UpdateTrustService(prisma, audit, null) };
}

const dir = mkdtempSync(join(tmpdir(), 'rem0te-trust-default-'));
mkdirSync(join(dir, 'metadata'), { recursive: true });
writeFileSync(join(dir, 'metadata', 'root.json'), '{}');
writeFileSync(join(dir, 'metadata', 'timestamp.json'), '{}');
const prev = process.env.UPDATE_REPO_DIR;
const configured = (on) => { process.env.UPDATE_REPO_DIR = on ? dir : ''; };

try {
  console.log('\nChosen modes are kept');
  {
    configured(true);
    for (const m of ['legacy_allowed', 'signed_only']) {
      const { st, svc } = fakes({ updateTrustMode: m });
      const r = await svc.mode();
      check(`${m}, chosen: kept as chosen, nothing written`, r.mode === m && r.modeSource === 'chosen' && st.writes === 0 && st.audits.length === 0, j(r));
    }
  }

  console.log('\nNobody chose, no signed repository');
  {
    configured(false);
    for (const [label, row] of [['no row', undefined], ['NULL', { updateTrustMode: null }], ['an unknown value', { updateTrustMode: 'everything' }]]) {
      const { st, svc } = fakes(row);
      const r = await svc.mode();
      check(`${label}: legacy_allowed, labelled unsigned, nothing written`, r.mode === 'legacy_allowed' && r.modeSource === 'unsigned' && st.writes === 0 && st.creates === 0 && st.audits.length === 0, j(r));
      check(`${label}: the heartbeat gate passes a legacy agent (the only way an unsigned portal installs)`, (await svc.gateForHeartbeat('legacy')) === 'pass');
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

  console.log('\nThe move away from the default is still a reviewed widening');
  {
    configured(true);
    const requests = [];
    const { svc } = fakes({ updateTrustMode: null });
    svc.trust = { request: async (_a, p) => { requests.push(p); return { pendingReview: true }; } };
    const r = await svc.setMode({ userId: 'u1' }, { mode: 'legacy_allowed', legacyPortalMigration: false });
    check('signed_only by default → legacy_allowed: sent to an independent reviewer, nothing applied', r.pendingReview === true && requests.length === 1 && requests[0].kind === 'update_trust'
      && requests[0].widening.some((w) => /portal-served installers/.test(w)), j(requests));
  }
} finally {
  if (prev === undefined) delete process.env.UPDATE_REPO_DIR; else process.env.UPDATE_REPO_DIR = prev;
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

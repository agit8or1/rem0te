#!/usr/bin/env node
/**
 * Unit tests for 0.102 (UX P0-5): the ClientSt0r capabilities cache and its
 * circuit breaker (audit F-16, acceptance P-3), and the console's
 * integration status read (audit F-4, standalone S-1/S-2). No database, no
 * network: the fetcher and the clock are fakes.
 *
 *   cd apps/api && npx nest build && node scripts/unit-integration-status.mjs
 */
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist', 'integration');
const C = require(path.join(dist, 'capability-cache.js'));

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

const peer = { id: 'clientst0r-test' };
const other = { id: 'clientst0r-other' };
const doc = { contract: 'ticket-rmm-v1', peer_id: 'clientst0r-test', inference_tasks: [] };

function rig({ fail = false, delayMs = 0 } = {}) {
  const r = { t: 1_000_000, calls: 0, fail, release: null };
  const fetcher = async () => {
    r.calls++;
    if (delayMs) await new Promise((ok) => { r.release = ok; });
    if (r.fail) { const e = new Error('down'); e.code = 'CAPABILITIES_UNREACHABLE'; throw e; }
    return doc;
  };
  r.cache = new C.CapabilityCache(fetcher, { ttlMs: 60_000, openMs: 60_000, now: () => r.t, codeOf: (e) => e.code ?? 'X' });
  return r;
}

// ── A healthy peer ──────────────────────────────────────────────────────────
{
  const r = rig();
  const a = await r.cache.get(peer);
  const b = await r.cache.get(peer);
  check('a success is returned and believed for the TTL: one request for two reads', a.ok && b.ok && b.doc === doc && r.calls === 1, `calls ${r.calls}`);
  r.t += 59_999; await r.cache.get(peer);
  check('still believed one millisecond before the TTL', r.calls === 1);
  r.t += 1; await r.cache.get(peer);
  check('asked again once the TTL has passed', r.calls === 2);
  await r.cache.get(other);
  check('each peer has its own entry', r.calls === 3 && r.cache.asked.get('clientst0r-other') === 1);
  // 0.173 (CX-4): the time it was read from the peer, so a page can say "as of"; nothing else internal.
  check('the answer carries the time it was read and no other internals', JSON.stringify(Object.keys(a)) === '["ok","doc","at"]' && a.at === b.at);
  r.t += 5; const c = await r.cache.get(peer);
  check('a cached answer keeps the time it was read, not the time it is handed out', c.at === a.at + 60_000, `${c.at} vs ${a.at}`);
}

// ── A down peer: the breaker ────────────────────────────────────────────────
{
  const r = rig({ fail: true });
  const a = await r.cache.get(peer);
  check('a failure is an answer, never a throw, with the fetcher\'s code', !a.ok && a.code === 'CAPABILITIES_UNREACHABLE');
  check('the breaker is open after a failure', r.cache.isOpen(peer.id));
  for (let i = 0; i < 50; i++) { r.t += 1_000; await r.cache.get(peer); }
  check('a down peer is asked once a minute, not on every view: fifty reads over 50 s, one request', r.calls === 1, `calls ${r.calls}`);
  r.t += 10_000; await r.cache.get(peer);
  check('after the minute it is asked once more', r.calls === 2);
  r.fail = false; r.t += 60_000;
  const c = await r.cache.get(peer);
  check('a success closes the breaker', c.ok && !r.cache.isOpen(peer.id) && r.calls === 3);
}

// ── A slow peer: single flight ──────────────────────────────────────────────
{
  const r = rig({ delayMs: 1 });
  const reads = Array.from({ length: 20 }, () => r.cache.get(peer));
  await new Promise((ok) => setTimeout(ok, 0));
  r.release();
  const out = await Promise.all(reads);
  check('twenty concurrent reads of an empty cache send one request and share it', r.calls === 1 && out.every((x) => x.ok), `calls ${r.calls}`);
  await r.cache.get(peer);
  check('and the shared answer is then cached', r.calls === 1);
}

// ── Timings ─────────────────────────────────────────────────────────────────
{
  const d = C.capsTimings({});
  check('defaults: believed 60 s, open 60 s', d.ttlMs === 60_000 && d.openMs === 60_000);
  check('TTL 0 (the browser suite) asks every time, including after a failure', JSON.stringify(C.capsTimings({ INTEGRATION_CAPABILITIES_TTL_MS: '0' })) === '{"ttlMs":0,"openMs":0}');
  check('a longer TTL never keeps a down peer unasked for more than a minute', C.capsTimings({ INTEGRATION_CAPABILITIES_TTL_MS: '600000' }).openMs === 60_000);
  check('nonsense falls back to the default', C.capsTimings({ INTEGRATION_CAPABILITIES_TTL_MS: 'soon' }).ttlMs === 60_000 && C.capsTimings({ INTEGRATION_CAPABILITIES_TTL_MS: '-5' }).ttlMs === 60_000);
}

// ── Source: one cache, every caller ─────────────────────────────────────────
const src = (f) => readFileSync(path.join(here, '..', 'src', 'integration', f), 'utf8');
const cache = src('capability-cache.ts');
check('capability-cache.ts is pure: type imports only, no clock but the injected one', !/^import (?!type )/m.test(cache) && !/fetch\(|setTimeout|process\.env/.test(cache.replace(/export function capsTimings[\s\S]*$/, '')));
const client = src('timeline.client.ts'), svc = src('timeline.service.ts'), tickets = src('ticket-request.client.ts');
check('one shared cache, built in timeline.client.ts', (client.match(/new CapabilityCache\(/g) ?? []).length === 1 && /export const peerCapabilities = new CapabilityCache\(fetchPeerCapabilities,/.test(client));
check('the AI summary gate and the PSA connector read through it; nothing else fetches capabilities',
  /peerCapabilities\.get\(peer\)/.test(svc) && /peerCapabilities\.get\(peer\)/.test(tickets) && !/fetchPeerCapabilities/.test(svc + tickets) && !/new Map<string, \{ at: number/.test(svc));

// ── The status read ─────────────────────────────────────────────────────────
const ctl = src('integration-status.controller.ts');
check('status: any signed-in person, no capability, rate-limited, never cached',
  /@Controller\('integrations'\)\s*@UseGuards\(JwtAuthGuard\)/.test(ctl) && /@Get\('status'\)/.test(ctl) && /@RateLimit\(60\)/.test(ctl) && /no-store/.test(ctl) && !/RequireCapability|PlatformAdmin/.test(ctl));
check('status names no peer, host or key, and contacts nothing',
  /data: \{ clientst0r: \{ configured: [^}]*, readable \} \}/.test(ctl) && !/peer\.id|\.host|keyId|publicKey|fetch|prisma|peerCapabilities/.test(ctl));
check('status is registered in the integration module', /controllers: \[[^\]]*IntegrationStatusController/.test(src('integration.module.ts')));

console.log(`unit-integration-status: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }

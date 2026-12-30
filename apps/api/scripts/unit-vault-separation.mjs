#!/usr/bin/env node
// Tests for vault separation (0.288, sec.integration-key-scopes, §295;
// ClientSt0r feature 17): nothing that opens a computer leaves for ClientSt0r.
//
//   - apikeys/integration-key-scopes.ts: the scopes whose answers carry a
//     credential are real scopes, enrollment:write is one, and the warning is
//     given only for a live key holding one in a mapped business;
//   - the public API's routes: every handler whose answer carries a token is
//     under one of those scopes (read from the controller's source);
//   - integration/timeline.ts redactForPeer and buildTimelinePayload (what
//     ticket-rmm-v1 sends): a RustDesk password in its sealed envelope, an API
//     key, a tray key, a private key, a device secret and a 64-hex digest are
//     all gone from the payload;
//   - connect/connect-sync-policy.ts secretFindings (the Connect outbox's
//     second line): rem0te's own credential formats are refused by value, and
//     ordinary values (ids, digests used as ids, times) are not;
//   - connect/connect-clientst0r.ts alertItem / healthItem: what the
//     rem0te-clientst0r/1 profile carries is ids, enums and a time, nothing else.
//
// Runs against dist:
//   cd apps/api && npx nest build && node scripts/unit-vault-separation.mjs

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync, randomBytes } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const require = createRequire(import.meta.url);
const K = require(join(API, 'dist', 'apikeys', 'integration-key-scopes.js'));
const T = require(join(API, 'dist', 'integration', 'timeline.js'));
const P = require(join(API, 'dist', 'connect', 'connect-sync-policy.js'));
const CS = require(join(API, 'dist', 'connect', 'connect-clientst0r.js'));
const src = (p) => readFileSync(join(API, 'src', p), 'utf8');

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const hex = (n) => randomBytes(n).toString('hex');

section('Credential-bearing scopes');
{
  const apiScopes = [...src('apikeys/apikeys.service.ts').match(/export const API_SCOPES = \[([\s\S]*?)\] as const;/)[1].matchAll(/'([a-z:]+)'/g)].map((m) => m[1]);
  const names = K.credentialScopeNames();
  check(names.length >= 1 && names.every((s) => apiScopes.includes(s)), 'every credential-bearing scope is a real API scope', JSON.stringify(names));
  check(names.includes('enrollment:write'), 'enrollment:write is one (it answers a usable install token, §152)');
  check(JSON.stringify(K.credentialScopesOf(['computers:read', 'enrollment:write', 'companies:read'])) === '["enrollment:write"]' && K.credentialScopesOf(['computers:read']).length === 0,
    'credentialScopesOf picks only those');
  const now = Date.UTC(2026, 11, 24);
  const live = { scopes: ['enrollment:write', 'computers:read'], revokedAt: null, expiresAt: null };
  check(JSON.stringify(K.keyScopeWarning(live, ['ticket-rmm-v1'], now)) === '{"scopes":["enrollment:write"],"channels":["ticket-rmm-v1"]}', 'a live enrollment:write key in a business mapped on ticket-rmm-v1 is warned about');
  check(JSON.stringify(K.keyScopeWarning(live, ['ticket-rmm-v1', 'connect', 'connect'], now)?.channels) === '["connect","ticket-rmm-v1"]', 'both channels, each once');
  check(K.keyScopeWarning(live, [], now) === null, 'no mapping: no warning (nothing is drawn that does not apply)');
  check(K.keyScopeWarning({ ...live, scopes: ['computers:read'] }, ['connect'], now) === null, 'no credential-bearing scope: no warning');
  check(K.keyScopeWarning({ ...live, revokedAt: new Date(now - 1) }, ['connect'], now) === null && K.keyScopeWarning({ ...live, expiresAt: new Date(now) }, ['connect'], now) === null,
    'a revoked or expired key: no warning');
}

section('The public API: an answer carrying a token is under a credential-bearing scope');
{
  const ctl = src('public-api/public-api.controller.ts');
  const handlers = ctl.split(/\n {2}@(?=Get|Post|Put|Patch|Delete)/).slice(1);
  const carrying = handlers.filter((h) => /\btoken: record\.token|permanentPassword|decryptPassword|agentSecret|openSecret|sealed|privateKey/.test(h));
  const scopesOf = (h) => [...h.matchAll(/@RequireScopes\(([^)]*)\)/g)].flatMap((m) => [...m[1].matchAll(/'([a-z:]+)'/g)].map((x) => x[1]));
  check(carrying.length >= 1 && carrying.every((h) => scopesOf(h).length && scopesOf(h).every((s) => K.credentialScopeNames().includes(s))),
    `the ${carrying.length} handler(s) answering a token are all under credential-bearing scopes`, carrying.map((h) => h.slice(0, 80)).join(' | '));
}

section('ticket-rmm-v1: redactForPeer and the timeline payload');
{
  const sealed = `${hex(12)}:${hex(16)}:${hex(9)}`; // a short password's envelope: every part under 32 hex
  const sealed16 = `${hex(16)}:${hex(16)}:${hex(40)}`;
  const apiKey = `rk_${hex(24)}`;
  const tray = `tk_${hex(12)}.${randomBytes(32).toString('base64url')}`;
  const secret = randomBytes(32).toString('base64url');
  const digest = hex(32);
  const pem = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const text = `rd ${sealed} and ${sealed16}; key ${apiKey}; tray ${tray}; secret ${secret}; digest ${digest}; ${pem}; password: hunter2`;
  const r = T.redactForPeer(text);
  const left = [sealed, sealed16, apiKey, tray, secret, digest, 'hunter2', sealed.split(':')[0], sealed.split(':')[2], tray.split('.')[0].slice(3)].filter((x) => r.text.includes(x));
  check(left.length === 0, 'a sealed envelope (short or long), an API key, a tray key (both halves), a device secret, a digest and a labelled password are gone', String(left.length) + ' values left');
  const pemBody = pem.split('\n')[1];
  check(!!pemBody && !r.text.includes(pemBody), 'a private key\'s body is gone');
  check(r.counts.secret >= 3 && r.counts.token >= 4, 'and counted by kind, never by value', JSON.stringify(r.counts));
  const plain = T.redactForPeer('Printer jammed at 10:30:00 on 2026-12-24; ticket T-1001 reopened.');
  check(plain.text === 'Printer jammed at 10:30:00 on 2026-12-24; ticket T-1001 reopened.', 'ordinary prose is left alone', plain.text);
  const snap = {
    id: 'ep1', platform: 'Windows', osVersion: '11', agentVersion: '0.288.0', status: 'ACTIVE', isOnline: true, lastSeenAt: new Date(), createdAt: new Date(),
    notes: [{ createdAt: new Date(), content: `RustDesk pw is ${sealed}; LAPS escrow ${sealed16}`, isPinned: false }],
    sessions: [{ createdAt: new Date(), status: 'ENDED', issueDescription: `gave ${apiKey}`, disposition: `tray ${tray}`, duration: 60 }],
  };
  const out = JSON.stringify(T.buildTimelinePayload(snap));
  check(![sealed, sealed16, apiKey, tray.split('.')[1]].some((x) => out.includes(x)), 'the device timeline payload carries none of them');
}

section('Agit8or Connect: secretFindings refuses rem0te\'s own credential formats');
{
  const ephemeralPem = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  for (const [name, v] of [['an API key', `rk_${hex(24)}`], ['a tray key', `tk_${hex(12)}.${randomBytes(32).toString('base64url')}`], ['a sealed envelope (12-byte IV)', `${hex(12)}:${hex(16)}:${hex(6)}`],
    ['a sealed envelope (16-byte IV)', `${hex(16)}:${hex(16)}:${hex(30)}`], ['a private key', ephemeralPem],
    ['a truncated OpenSSH key', '-----BEGIN OPENSSH PRIVATE KEY-----'], ['one inside prose', `note: rk_${hex(24)} given`]]) {
    check(P.secretFindings({ note: v }).length === 1, `${name} is refused by value`);
  }
  for (const k of ['rustdesk_password', 'agentSecret', 'laps_escrow', 'private_key', 'install_token', 'rustdeskId']) {
    check(P.secretFindings({ [k]: 'x' }).length === 1, `a member named ${k} is refused`);
  }
  const ordinary = { id: '3f2504e0-4f89-11d3-9a0c-0305e82c3301', digest: hex(32), at: '2026-12-24T10:00:00Z', name: 'FRONTDESK-01', time: '10:30:00', mac: 'aa:bb:cc:dd:ee:ff' };
  check(P.secretFindings(ordinary).length === 0, 'ordinary values (a UUID, a digest used as an id, a time, a name, a MAC) are not', JSON.stringify(P.secretFindings(ordinary)));
}

section('rem0te-clientst0r/1 items: ids, enums and a time');
{
  const id = 'c' + hex(12);
  const a = CS.alertItem({ id, endpointId: 'c' + hex(12), kind: 'OFFLINE', severity: 'CRITICAL', firstSeenAt: new Date(), resolvedAt: null }, 'alert.raised');
  const h = CS.healthItem('c' + hex(12), 'offline', new Date());
  check(!!a && JSON.stringify(Object.keys(a.data).sort()) === '["asset_id","condition","incident_id","observed_at","schema","severity"]', 'an alert carries its id, its computer\'s id, severity, condition, time and schema only', JSON.stringify(a?.data));
  check(!!h && JSON.stringify(Object.keys(h.data).sort()) === '["device_id","observed_at","schema","state"]', 'health carries the computer\'s id, its state, time and schema only', JSON.stringify(h?.data));
  check(P.secretFindings(a.data).length === 0 && P.secretFindings(h.data).length === 0, 'and neither trips the credential filter');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);

#!/usr/bin/env node
/**
 * Unit proof of 0.156 (ux.alert-ticket-links, §148): the alerts list and
 * detail link a ticket only where the server decided one, exactly as the
 * device page does. Against the compiled code, with in-memory stand-ins.
 *
 *   - PsaService.linksForAlertTickets: one connector read for every row;
 *     an automatic ticket's URL is a link only when it is https to exactly the
 *     ticket link host of the connector that sent it (its scope and kind);
 *     no host, another host, a port, credentials, http or a connector gone
 *     is null; nothing is read when no row could be a link;
 *   - MonitoringAdminService.ticketLinks: a ClientSt0r ticket links only to
 *     its own peer's events host, and only when that host would pass as a
 *     ticket link host (never loopback, an address or .local); an unknown
 *     peer, no peers file or an unreadable one is text;
 *   - the alerts list and detail draw an anchor only from `link`, and the URL
 *     as text otherwise; no anchor is built from `url`.
 *
 *   cd apps/api && npx nest build && node scripts/unit-alert-ticket-links.mjs
 */
import { join, dirname } from 'node:path';
import { URL, fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
require('reflect-metadata');
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const { PsaService } = dist('psa', 'psa.service.js');
const { MonitoringAdminService } = dist('monitoring', 'monitoring-admin.service.js');
const peers = dist('integration', 'peers.js');
const root = join(here, '..', '..', '..');

let pass = 0, fail = 0;
const check = (name, ok, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const j = (x) => JSON.stringify(x);

section('PsaService.linksForAlertTickets: the connector that sent it decides');
{
  const reads = [];
  const conns = [
    { scopeKey: 'b:biz-a', kind: 'webhook', ticketLinkHost: 'psa.example.com' },
    { scopeKey: 'b:biz-b', kind: 'webhook', ticketLinkHost: null },
    { scopeKey: 'global', kind: 'email', ticketLinkHost: 'msp.example.net' },
  ];
  const prisma = { psaConnector: { findMany: async (q) => { reads.push(q); return conns.filter((c) => q.where.scopeKey.in.includes(c.scopeKey)); } } };
  const svc = Object.create(PsaService.prototype); svc.prisma = prisma;
  const row = (o) => ({ customerId: 'biz-a', connectorKind: 'webhook', connectorScope: 'business', url: 'https://psa.example.com/tickets/1', ...o });
  const rows = [
    row({}),
    row({ url: 'https://psa.example.com:8443/tickets/1' }),
    row({ url: 'http://psa.example.com/tickets/1' }),
    row({ url: 'https://user:pw@psa.example.com/tickets/1' }),
    row({ url: 'https://psa.example.com.evil.example/tickets/1' }),
    row({ url: 'https://other.example.com/tickets/1' }),
    row({ customerId: 'biz-b' }),
    row({ connectorKind: 'email' }),
    row({ connectorScope: 'global', connectorKind: 'email', url: 'https://msp.example.net/t/9' }),
    row({ connectorScope: 'global', url: 'https://msp.example.net/t/9' }),
    row({ url: null }),
    row({ connectorScope: null }),
    row({ customerId: null }),
  ];
  const out = await svc.linksForAlertTickets(rows);
  check('https to exactly the host: the URL itself', out[0] === 'https://psa.example.com/tickets/1', j(out[0]));
  check('a port, http, credentials, a longer host, another host: null', out.slice(1, 6).every((x) => x === null), j(out.slice(1, 6)));
  check('a connector with no ticket link host: null', out[6] === null);
  check('the right scope but another kind: null (the connector that sent it, not another)', out[7] === null);
  check('the global connector\'s own host, for a global ticket', out[8] === 'https://msp.example.net/t/9' && out[9] === null, j(out.slice(8, 10)));
  check('no URL, no scope, a business ticket with no business: null', out.slice(10).every((x) => x === null));
  check('one connector read for every row, by scope key only', reads.length === 1 && j(reads[0].where.scopeKey.in.sort()) === j(['b:biz-a', 'b:biz-b', 'global']) && j(Object.keys(reads[0].select).sort()) === j(['kind', 'scopeKey', 'ticketLinkHost']), j(reads));
  reads.length = 0;
  const none = await svc.linksForAlertTickets([row({ url: null }), row({ connectorKind: null })]);
  check('nothing that could be a link: no read at all', reads.length === 0 && j(none) === '[null,null]');
  check('no rows: no read', j(await svc.linksForAlertTickets([])) === '[]' && reads.length === 0);
}

section('MonitoringAdminService.ticketLinks: a ClientSt0r ticket only to its own peer\'s host');
{
  const realLoad = peers.loadTrust;
  const trust = (hosts) => ({ peers: new Map(Object.entries(hosts).map(([id, h]) => [id, { eventsUrl: new URL(`https://${h}/api/events`) }])) });
  const self = { psa: { linksForAlertTickets: async (rs) => rs.map((r) => (r.url === 'https://psa.example.com/t/1' ? r.url : null)) } };
  const alert = (o) => ({ id: o.id, customerId: 'biz-a', autoTicket: null, ticketUrl: null, ticketPeerId: null, ...o });
  const run = (rows) => MonitoringAdminService.prototype.ticketLinks.call(self, rows);
  try {
    peers.loadTrust = () => trust({ 'cs-1': 'clientst0r.example.com', 'cs-ip': '203.0.113.7', 'cs-local': 'cs.local' });
    const m = await run([
      alert({ id: 'a1', ticketPeerId: 'cs-1', ticketUrl: 'https://clientst0r.example.com/tickets/7' }),
      alert({ id: 'a2', ticketPeerId: 'cs-1', ticketUrl: 'https://elsewhere.example.com/tickets/7' }),
      alert({ id: 'a3', ticketPeerId: 'cs-ip', ticketUrl: 'https://203.0.113.7/tickets/7' }),
      alert({ id: 'a4', ticketPeerId: 'cs-local', ticketUrl: 'https://cs.local/tickets/7' }),
      alert({ id: 'a5', ticketPeerId: 'cs-gone', ticketUrl: 'https://clientst0r.example.com/tickets/7' }),
      alert({ id: 'a6', ticketPeerId: 'cs-1', ticketUrl: 'https://clientst0r.example.com:444/tickets/7' }),
      alert({ id: 'a7', autoTicket: { connectorKind: 'webhook', connectorScope: 'business', url: 'https://psa.example.com/t/1' } }),
      alert({ id: 'a8', autoTicket: { connectorKind: 'webhook', connectorScope: 'business', url: 'https://psa.example.com/t/2' } }),
      alert({ id: 'a9' }),
    ]);
    check('the peer\'s own events host: a link', m.get('a1').ticket === 'https://clientst0r.example.com/tickets/7', j(m.get('a1')));
    check('another host than the peer\'s: text', m.get('a2').ticket === null);
    check('a peer at an address, or under .local: text, never a link', m.get('a3').ticket === null && m.get('a4').ticket === null);
    check('a peer this server does not know: text', m.get('a5').ticket === null);
    check('the peer\'s host with a port: text', m.get('a6').ticket === null);
    check('the automatic ticket\'s link is the PSA service\'s answer, row by row', m.get('a7').auto === 'https://psa.example.com/t/1' && m.get('a8').auto === null && m.get('a7').ticket === null);
    check('an alert with no ticket: neither', m.get('a9').auto === null && m.get('a9').ticket === null);
    peers.loadTrust = () => null;
    const n = await run([alert({ id: 'b1', ticketPeerId: 'cs-1', ticketUrl: 'https://clientst0r.example.com/tickets/7' })]);
    check('no peers configured: text', n.get('b1').ticket === null);
    peers.loadTrust = () => { throw new Error('unreadable'); };
    const t = await run([alert({ id: 'c1', ticketPeerId: 'cs-1', ticketUrl: 'https://clientst0r.example.com/tickets/7' })]);
    check('a peers file that cannot be read: text, and the list still answers', t.get('c1').ticket === null);
  } finally { peers.loadTrust = realLoad; }
}

section('The console draws an anchor only from link');
{
  const ui = readFileSync(join(root, 'apps', 'web', 'components', 'monitoring', 'alerts.tsx'), 'utf8');
  const hrefs = [...ui.matchAll(/href=\{([^}]+)\}/g)].map((m) => m[1].trim());
  check('no anchor is built from a ticket\'s url', !hrefs.some((h) => /(ticket|autoTicket|\bt)\.url\b/.test(h)), j(hrefs));
  check('the detail: the ClientSt0r ticket and the automatic ticket link from link, else text', /data\.ticket\.link\s*\?/.test(ui) && /data-testid="alert-ticket-link"/.test(ui) && /data-testid="alert-ticket-text"/.test(ui)
    && /data\.autoTicket\.link\s*\?/.test(ui) && /data-testid="auto-ticket-link"/.test(ui) && /data-testid="auto-ticket-text"/.test(ui));
  check('the list\'s badge: a link only from t.link', /t\.link\s*\?/.test(ui) && /href=\{t\.link\}/.test(ui));
  check('every ticket anchor opens apart, without a referrer', [...ui.matchAll(/<a[^>]*href=\{(?:t\.link|data\.ticket\.link|data\.autoTicket\.link)\}[^>]*>/g)].every((m) => /target="_blank"/.test(m[0]) && /rel="noopener noreferrer"/.test(m[0]))
    && (ui.match(/href=\{(?:t\.link|data\.ticket\.link|data\.autoTicket\.link)\}/g) ?? []).length === 3);
  const svc = readFileSync(join(here, '..', 'src', 'monitoring', 'monitoring-admin.service.ts'), 'utf8');
  check('the list, the detail and the device tab each decide through ticketLinks', (svc.match(/await this\.ticketLinks\(/g) ?? []).length === 3);
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
/**
 * 0.326 (§352; pm.os-support-fleet-warning, pm.quality-update-staleness):
 * out-of-support Windows across the fleet (the device list's badge and
 * filter, the dashboard count), the WINDOWS_SUPPORT monitor's decision, and
 * a monthly update that stalled, judged from the Security Update Guide months
 * the msrc feed stores.
 *
 * Pure: no database, no API. Needs a built dist (`npx nest build`).
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const F = require(path.join(dist, 'patching/os-support-fleet.js'));
const I = require(path.join(dist, 'diagnostics-catalog/interpret.js'));
const E = require(path.join(dist, 'monitoring/engine.js'));
const EV = require(path.join(dist, 'monitoring/evidence.js'));
const Q = require(path.join(dist, 'endpoints/list-query.js'));
const G = require(path.join(dist, 'device-views/group-rule.js'));

let pass = 0, fail = 0; const failures = [];
const check = (c, m, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${m}`); } else { fail++; failures.push(m); console.log(`  \x1b[31m✗\x1b[0m ${m}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const refusal = (fn) => { try { fn(); return null; } catch (e) { return e; } };

const DAY = 86_400_000;
const NOW = new Date('2027-01-01T12:00:00Z').getTime();
const INV = new Date('2027-01-01T06:00:00Z');
const win = (osCaption, osBuild, o = {}) => ({ platform: 'windows', osCaption, osBuild, inventoryAt: INV, ...o });

section('One computer: Windows support, by osSupport()');
{
  // The three production shapes of 2027-01-01.
  const w10 = F.fleetOsSupport(win('Microsoft Windows 10 Pro', '19045'), NOW);
  check(w10.state === 'ended' && w10.endsOn === '2025-10-14' && /Extended Security Updates, which cannot be seen from here/.test(w10.detail), 'Windows 10 22H2 Pro: ended 2025-10-14, and it says ESU cannot be seen from here', J(w10));
  const w1121 = F.fleetOsSupport(win('Microsoft Windows 11 Pro', '22000'), NOW);
  check(w1121.state === 'ended' && w1121.endsOn === I.OS_SUPPORT['22000'].consumer, 'Windows 11 21H2 Pro: ended on the Home and Pro date');
  const w1123 = F.fleetOsSupport(win('Microsoft Windows 11 Pro', '22631'), NOW);
  check(w1123.state === 'ended' && w1123.endsOn === '2025-11-11', 'Windows 11 23H2 Pro: the consumer date (2025-11-11), ended');
  const w1123e = F.fleetOsSupport(win('Microsoft Windows 11 Enterprise', '22631'), NOW);
  check(w1123e.state === 'ended' && w1123e.endsOn === '2026-11-10', 'Windows 11 23H2 Enterprise: its own date (2026-11-10)');
  const w1125 = F.fleetOsSupport(win('Microsoft Windows 11 Pro', '26200'), NOW);
  check(w1125.state === 'supported' && w1125.endsOn === '2027-10-12', 'Windows 11 25H2 Pro: supported until 2027-10-12');
  const s2016 = F.fleetOsSupport(win('Microsoft Windows Server 2016 Standard', '14393'), NOW);
  check(s2016.state === 'ending' && s2016.endsOn === '2027-01-12', 'Windows Server 2016: ends 2027-01-12, inside the 90-day window');
  // Each state agrees with osSupport itself.
  const map = { critical: 'ended', warning: 'ending', healthy: 'supported', unknown: 'unknown' };
  const cases = [['Microsoft Windows 10 Pro', '19045'], ['Microsoft Windows 11 Pro', '26200'], ['Microsoft Windows Server 2016 Standard', '14393'], ['Microsoft Windows 11 Pro', '99999'], [null, null]];
  check(cases.every(([c, b]) => F.fleetOsSupport(win(c, b), NOW).state === map[I.osSupport(c, b, INV.toISOString(), NOW).state]), 'every state is osSupport\'s, renamed (critical → ended, warning → ending, healthy → supported)');
}

section('Unknown is never ended');
{
  check(F.fleetOsSupport(win(null, null), NOW).state === 'unknown', 'no inventory: unknown');
  check(F.fleetOsSupport(win('Microsoft Windows 11 Pro', '99999'), NOW).state === 'unknown', 'a build the table does not know: unknown');
  check(F.fleetOsSupport(win('', '19045'), NOW).state === 'unknown', 'no caption: unknown');
  check(F.fleetOsSupport(win('Microsoft Windows 10 Pro', '19045'), new Date('2028-01-01T00:00:00Z').getTime()).state === 'unknown', 'a table older than a year: unknown, not ended');
  check(F.fleetOsSupport({ platform: 'linux', osCaption: 'Ubuntu 24.04 LTS', osBuild: '19045', inventoryAt: INV }, NOW).state === 'not_assessed', 'Linux, even with a number that looks like a Windows build: not assessed');
  check(F.fleetOsSupport({ platform: null, osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', inventoryAt: INV }, NOW).state === 'not_assessed', 'no platform: not assessed (the list filter needs platform ILIKE win%)');
  check(F.isWindowsPlatform('Windows') && F.isWindowsPlatform('windows 11') && !F.isWindowsPlatform(' windows') && !F.isWindowsPlatform('darwin'), 'Windows by the platform prefix, as the list\'s SQL (ILIKE \'win%\')');
}

section('The list filter\'s pairs are osSupport\'s own');
{
  check(F.CHANNELS.every((ch) => I.osChannel(F.CHANNEL_CAPTION[ch]) === ch), 'each channel\'s caption is read as that channel by osChannel');
  const ended = F.supportPairs('ended', NOW), ending = F.supportPairs('ending', NOW);
  const has = (p, b, ch) => p.builds.some((x, i) => x === b && p.channels[i] === ch);
  check(has(ended, '19045', 'consumer') && has(ended, '22000', 'consumer') && has(ended, '22631', 'consumer') && has(ended, '22631', 'enterprise'), 'ended: 19045, 22000 and 22631 Home/Pro, and 22631 Enterprise');
  check(!has(ended, '26200', 'consumer') && !has(ended, '14393', 'server') && has(ending, '14393', 'server'), 'not ended: 25H2; Server 2016 is ending, not ended');
  check(ended.builds.length === ended.channels.length && ended.builds.every((b, i) => F.fleetOsSupport(win(F.CHANNEL_CAPTION[ended.channels[i]], b), NOW).state === 'ended'), 'every ended pair is ended by fleetOsSupport, pair by pair');
  const all = Object.keys(I.OS_SUPPORT).flatMap((b) => F.CHANNELS.map((ch) => [b, ch]));
  check(all.every(([b, ch]) => has(ended, b, ch) === (F.fleetOsSupport(win(F.CHANNEL_CAPTION[ch], b), NOW).state === 'ended')), 'and every table pair that is ended is in the list (none missed)');
  check(!ended.builds.includes('99999') && ended.builds.every((b) => b in I.OS_SUPPORT), 'only builds of the table: an unknown build can never match');
  const stale = new Date('2028-01-01T00:00:00Z').getTime();
  check(F.supportPairs('ended', stale).builds.length === 0 && F.supportPairs('ending', stale).builds.length === 0, 'a table older than a year gives no pairs at all: nothing matches, nothing counts');
  check(/server/.test(F.OS_CHANNEL_SQL) && /\\mLTS\[BC\]\\M/.test(F.OS_CHANNEL_SQL) && /\(enterprise\|education\|\\mIoT\\M\)/.test(F.OS_CHANNEL_SQL) && /ELSE 'consumer'/.test(F.OS_CHANNEL_SQL),
    'the SQL channel is osChannel\'s order: server, LTSB/LTSC as a word, Enterprise/Education/IoT as a word, else consumer');
  const src = readFileSync(path.join(here, '..', 'src', 'diagnostics-catalog', 'interpret.ts'), 'utf8');
  check(/if \(\/server\/i\.test\(caption\)\) return 'server';\s*if \(\/\\bLTS\[BC\]\\b\/i\.test\(caption\)\) return 'ltsc';\s*if \(\/enterprise\|education\|\\bIoT\\b\/i\.test\(caption\)\) return 'enterprise';\s*return 'consumer';/.test(src),
    'osChannel is still the rule OS_CHANNEL_SQL mirrors (change both together)');
}

section('The list parameter: closed, never a rule');
{
  check(Q.LIST_FILTER_KEYS.includes('osSupport') && Q.parseListFilters({ osSupport: 'ended' }).osSupport === 'ended' && Q.parseListFilters({ osSupport: 'ending' }).osSupport === 'ending', 'osSupport=ended|ending is a list filter a saved view may store');
  check(!!refusal(() => Q.parseListFilters({ osSupport: 'unknown' })) && !!refusal(() => Q.parseListFilters({ osSupport: "ended' OR 1=1" })), 'any other value is a 400, never ignored into a wider view');
  check(Q.parseListFilters({}).osSupport === undefined, 'absent is absent');
  check(!!G.RULE_REFUSED.osSupport && !!refusal(() => G.parseRule({ osSupport: 'ended' })) && !G.RULE_KEYS.includes('osSupport'), 'a rule group may not select by it (RULE_REFUSED, with its reason)');
}

section('Monthly updates: qualityUpdateLag');
{
  const fix = (fixedRevision, daysAgo, o = {}) => ({ build: '26100', family: 'client', fixedRevision, kb: `KB50${fixedRevision}`, releasedAt: NOW - daysAgo * DAY, ...o });
  const FIXES = [fix(3000, 120), fix(3200, 90), fix(3400, 60), fix(3600, 30), fix(3650, 2)];
  const d = (o = {}) => ({ platform: 'windows', agentVersion: '0.325.0', osCaption: 'Microsoft Windows 11 Pro', osBuild: '26100', osRevision: 3400, inventoryAt: NOW - 6 * 3_600_000, ...o });
  let q = F.qualityUpdateLag(d(), FIXES, 'fresh', NOW);
  check(q.state === 'current' && q.missing === null, 'revision 3400 has every fix released more than 45 days ago (3600 is 30 days old): current', J(q));
  q = F.qualityUpdateLag(d({ osRevision: 3200 }), FIXES, 'fresh', NOW);
  check(q.state === 'behind' && q.missing?.fixedRevision === 3400 && q.missing.kb === 'KB503400' && q.days === 60, 'revision 3200 lacks the fix released 60 days ago: behind, naming it and its KB', J(q));
  check(/is missing the monthly update Microsoft released on \d{4}-\d{2}-\d{2} \(KB503400, revision 26100\.3400\), 60 days ago\./.test(q.detail) && /Check Windows Update on the device/.test(q.detail), 'its words: the date, the KB, the revision and what to check', q.detail);
  q = F.qualityUpdateLag(d({ osRevision: 2900 }), FIXES, 'fresh', NOW);
  check(q.state === 'behind' && q.missing?.fixedRevision === 3000 && q.days === 120, 'three months behind: it names the oldest missed month', J(q.missing));
  q = F.qualityUpdateLag(d({ osRevision: 3200 }), FIXES, 'fresh', NOW, { afterDays: 90 });
  check(q.state === 'current', 'with a 90-day window, 60 days behind is not yet behind');
  q = F.qualityUpdateLag(d({ osRevision: 3200 }), FIXES, 'fresh', NOW, { supportEnded: true });
  check(/Extended Security Updates only/.test(q.detail), 'on an ended build it says the fixes are Extended Security Updates only', q.detail);
  q = F.qualityUpdateLag(d({ osRevision: 3200, osCaption: 'Microsoft Windows Server 2025 Standard' }), FIXES, 'fresh', NOW);
  check(q.state === 'unknown' && q.reason === 'build_not_in_guide', 'a server of the same build is judged on server rows only: none stored, unknown');
}

section('Monthly updates: unknown is never current');
{
  const FIX = [{ build: '26100', family: 'client', fixedRevision: 3400, kb: 'KB1', releasedAt: NOW - 60 * DAY }];
  const d = (o = {}) => ({ platform: 'windows', agentVersion: '0.325.0', osCaption: 'Microsoft Windows 11 Pro', osBuild: '26100', osRevision: 3000, inventoryAt: NOW - 3_600_000, ...o });
  const r = (o, feed = 'fresh', fixes = FIX) => F.qualityUpdateLag(d(o), fixes, feed, NOW);
  check(r({ platform: 'linux' }).state === 'not_applicable', 'not Windows: not applicable');
  check(r({}, 'off').reason === 'feed_off' && r({}, 'stale').reason === 'feed_not_fresh' && r({}, 'empty').reason === 'feed_not_fresh', 'the feed off, stale or never fetched: unknown with the reason');
  check(r({ agentVersion: null }).reason === 'agent_version_unknown' && r({ agentVersion: '0.142.9' }).reason === 'agent_too_old', 'no agent version, or one before 0.143 (no revision): unknown');
  check(r({ osRevision: null }).reason === 'no_build' && r({ osBuild: null }).reason === 'no_build' && r({ inventoryAt: null }).reason === 'no_build', 'no build, revision or inventory time: unknown');
  check(r({ inventoryAt: NOW - 40 * 3_600_000 }).reason === 'stale_inventory', 'an inventory older than 36 hours: unknown');
  check(r({}, 'fresh', []).reason === 'build_not_in_guide', 'no stored month for this build: unknown');
  check(['feed_off', 'feed_not_fresh', 'agent_version_unknown', 'agent_too_old', 'no_build', 'stale_inventory', 'build_not_in_guide'].every((k) => typeof F.QUALITY_REASON_TEXT[k] === 'string' && F.QUALITY_REASON_TEXT[k].length > 20), 'every unknown has words');
}

section('The WINDOWS_SUPPORT monitor');
{
  check(E.MONITOR_KINDS.at(-1) === 'WINDOWS_SUPPORT' && E.MONITOR_KINDS.length === 21, 'WINDOWS_SUPPORT is the newest monitor kind');
  check(!E.RECOMMENDED.some((r) => r.kind === 'WINDOWS_SUPPORT') && J([...E.SUPPORT_KINDS]) === J(['WINDOWS_SUPPORT']), 'opt-in: not in RECOMMENDED; its own set');
  check(J(EV.EVIDENCE_BY_KIND.WINDOWS_SUPPORT) === J({ metric: 'windows.servicing_days', unit: 'days', source: 'inventory' }), 'its evidence: days, from the inventory');
  const def = E.parseParams('WINDOWS_SUPPORT', {});
  check(def.ok && def.params.daysBefore === 90 && def.params.behindDays === 45, 'defaults: 90 days before the end, 45 days for a missed monthly update');
  check(E.parseParams('WINDOWS_SUPPORT', { daysBefore: 0, behindDays: 0 }).ok && E.parseParams('WINDOWS_SUPPORT', { behindDays: 30 }).ok && E.parseParams('WINDOWS_SUPPORT', { behindDays: 180 }).ok, 'both may be off (0); 30–180 days for the update window');
  check(!E.parseParams('WINDOWS_SUPPORT', { behindDays: 10 }).ok && !E.parseParams('WINDOWS_SUPPORT', { behindDays: 181 }).ok && !E.parseParams('WINDOWS_SUPPORT', { daysBefore: 366 }).ok && !E.parseParams('WINDOWS_SUPPORT', { other: 1 }).ok, 'out of bounds or unknown parameters are refused');
  const rule = (params = {}) => ({ id: 'r', scopeKey: 'global', key: 'windows-support', kind: 'WINDOWS_SUPPORT', enabled: true, severity: 'WARNING', params, name: 'Windows support' });
  const st = { breachCount: 0, okCount: 0, breachSince: null, lastValue: null };
  const f = (o = {}) => ({ platform: 'windows', agentVersion: '0.325.0', osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', osRevision: 6456, inventoryAt: NOW - 3_600_000, ...o });
  const now = new Date(NOW);
  let v = E.evaluateWindowsSupport(rule(), f(), 'PC-W10', [], 'off', st, now);
  check(v.verdict === 'breach' && v.detail.cause === 'ended' && v.title === 'PC-W10: Windows no longer receives security updates (ended 2025-10-14)', 'Windows 10 22H2: ended, titled with the date and no day count', J(v));
  check(/unless this device has Extended Security Updates, which cannot be seen from here/.test(v.detail.supportDetail) && v.detail.fix === F.SUPPORT_FIX && /Upgrade it to a supported Windows release, or enrol it in Extended Security Updates where Microsoft offers them/.test(v.detail.fix), 'its text says ESU cannot be seen and gives the fix', J(v.detail));
  check(EV.AlertEvidence.safeParse(v.detail.evidence).success && v.detail.evidence.metric === 'windows.servicing_days' && v.detail.evidence.value < 0 && v.detail.evidence.subject === 'end of support', 'its evidence parses: days left, negative once ended', J(v.detail.evidence));
  const later = E.evaluateWindowsSupport(rule(), f(), 'PC-W10', [], 'off', st, new Date(NOW + 3 * DAY));
  check(later.title === v.title && later.detail.cause === v.detail.cause, 'three days later the title and cause are the same: the sweep leaves an open alert alone, so nothing is notified twice');
  v = E.evaluateWindowsSupport(rule(), f({ osCaption: 'Microsoft Windows Server 2016 Standard', osBuild: '14393' }), 'SRV', [], 'off', st, now);
  check(v.verdict === 'breach' && v.detail.cause === 'ending' && v.title === 'SRV: Windows stops receiving security updates on 2027-01-12', 'Server 2016: ending, titled with the date');
  v = E.evaluateWindowsSupport(rule({ daysBefore: 0 }), f({ osCaption: 'Microsoft Windows Server 2016 Standard', osBuild: '14393' }), 'SRV', [], 'off', st, now);
  check(v.verdict === 'ok' && v.clear, 'with daysBefore 0, ending soon does not alert');
  v = E.evaluateWindowsSupport(rule({ daysBefore: 365 }), f({ osCaption: 'Microsoft Windows 11 Pro', osBuild: '26200' }), 'W11', [], 'off', st, now);
  check(v.verdict === 'breach' && v.detail.cause === 'ending', 'with daysBefore 365, a build ending in 284 days is ending');
  v = E.evaluateWindowsSupport(rule(), f({ osCaption: 'Microsoft Windows 11 Pro', osBuild: '99999' }), 'ODD', [], 'fresh', st, now);
  check(v.verdict === 'ok' && v.clear, 'a build the table does not know clears, never raises');
  v = E.evaluateWindowsSupport(rule(), f({ platform: 'linux', osCaption: 'Ubuntu', osBuild: '19045' }), 'LNX', [], 'fresh', st, now);
  check(v.verdict === 'ok', 'Linux never raises');
  const fixes = [{ build: '26200', family: 'client', fixedRevision: 7000, kb: 'KB5099999', releasedAt: NOW - 60 * DAY }];
  const stall = f({ osCaption: 'Microsoft Windows 11 Pro', osBuild: '26200', osRevision: 6000 });
  v = E.evaluateWindowsSupport(rule(), stall, 'STALL', fixes, 'fresh', st, now);
  check(v.verdict === 'breach' && v.detail.cause === 'behind' && v.title === `STALL: missing the monthly Windows update released ${new Date(NOW - 60 * DAY).toISOString().slice(0, 10)}` && v.detail.missing.kb === 'KB5099999', 'a supported build 60 days behind: behind, titled with the release date', J(v));
  check(EV.AlertEvidence.safeParse(v.detail.evidence).success && v.detail.evidence.subject === 'monthly update' && v.detail.evidence.value === 60, 'its evidence: 60 days since the missed update');
  check(E.evaluateWindowsSupport(rule(), stall, 'STALL', fixes, 'stale', st, now).verdict === 'ok', 'the feed not fresh: never behind');
  check(E.evaluateWindowsSupport(rule({ behindDays: 0 }), stall, 'STALL', fixes, 'fresh', st, now).verdict === 'ok', 'behindDays 0: the update check is off');
  const endedAndBehind = E.evaluateWindowsSupport(rule(), f(), 'PC-W10', [{ build: '19045', family: 'client', fixedRevision: 7000, kb: null, releasedAt: NOW - 60 * DAY }], 'fresh', st, now);
  check(endedAndBehind.detail.cause === 'ended', 'ended outranks behind: one alert, the more serious cause');
  check(E.evaluateWindowsSupport({ ...rule(), kind: 'OFFLINE' }, f(), 'X', [], 'off', st, now).verdict === 'skip', 'another kind is skipped');
}

section('Migration 0420');
{
  const sql = readFileSync(path.join(here, '..', 'prisma', 'migrations', '0420_windows_support_monitor', 'migration.sql'), 'utf8');
  check(/ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'WINDOWS_SUPPORT';/.test(sql) && !/INSERT INTO|ADD COLUMN|CREATE TABLE/i.test(sql.replace(/^--.*$/gm, '')), 'adds the enum value; creates no monitor, column or table');
  const kinds = /"MonitorTicketPolicy_kinds" CHECK \(\s*"kinds" IS NULL OR "kinds" <@ ARRAY\[([^\]]*)\]/.exec(sql)?.[1];
  check(kinds && J(kinds.split(',').map((x) => x.trim().replace(/'/g, ''))) === J(E.MONITOR_KINDS), 'the automatic-ticket kinds CHECK is MONITOR_KINDS, in order', kinds);
}

console.log(`\nunit-os-support-fleet: ${pass} passed, ${fail} failed`);
if (fail) { for (const x of failures) console.log(`  FAIL ${x}`); process.exit(1); }

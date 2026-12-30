#!/usr/bin/env node
// Tests for technician collaboration (0.278, ra.technician-collaboration, §285):
//
//   - collaboration/collab-policy.ts: a note's text is plain, cleaned and
//     length-limited (control characters, C1, bidi overrides and zero-width
//     characters removed; CRLF to LF; what looks like a credential
//     [redacted] and counted); presence is bounded (heartbeat, TTL, minimum
//     write interval, sweep) and read only inside its TTL; remote sessions
//     count only when recent and open; the side rule hides people it
//     should; you are never listed among the others; replies hang only off a
//     root of the same thread; the mention mail never carries the note.
//   - The web's heartbeat interval is the API's, and the console sends no
//     heartbeat from anything but its interval and focus.
//   - Migration 0225: the CHECKs and the append-only trigger.
//
// Runs against dist:
//   cd apps/api && npx nest build && node scripts/unit-collaboration.mjs

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const ROOT = join(API, '..', '..');
const require = createRequire(import.meta.url);
const P = require(join(API, 'dist', 'collaboration', 'collab-policy.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const NOW = Date.UTC(2026, 11, 23, 12, 0, 0);
const at = (msAgo) => new Date(NOW - msAgo);

section('Note text: plain, cleaned, limited, secrets redacted');
{
  const c = P.cleanNoteText('Rebooted the print spooler.\r\nCustomer agreed.\rDone.');
  check(c && c.text === 'Rebooted the print spooler.\nCustomer agreed.\nDone.' && c.redacted === 0, 'CRLF and CR become LF; nothing redacted in ordinary text', JSON.stringify(c));
  const ctl = P.cleanNoteText('a\u0000b\u0007c\u001bd\u007fe\u0085f\tg\nh');
  check(ctl && ctl.text === 'abcdef\tg\nh', 'control characters (C0 but tab and LF, DEL, C1) are removed', JSON.stringify(ctl));
  const bidi = P.cleanNoteText('safe\u202Etxt.exe\u200B\u2066x\u2069\uFEFF');
  check(bidi && bidi.text === 'safetxt.exex', 'bidi overrides, zero-width characters and the BOM are removed', JSON.stringify(bidi));
  for (const [lo, hi] of [[0x200b, 0x200f], [0x2028, 0x202e], [0x2066, 0x2069], [0xfeff, 0xfeff]]) {
    const hidden = Array.from({ length: hi - lo + 1 }, (_, i) => String.fromCodePoint(lo + i)).join('');
    const left = String.fromCodePoint(lo - 1), right = String.fromCodePoint(hi + 1);
    check(P.cleanNoteText('a' + left + hidden + right + 'b')?.text === 'a' + left + right + 'b',
      'remove only the invisible code points in range ' + lo.toString(16) + '–' + hi.toString(16));
  }
  check(P.cleanNoteText('   \n\t  ') === null && P.cleanNoteText('') === null && P.cleanNoteText(null) === null && P.cleanNoteText(42) === null, 'blank, empty and non-strings are refused (null)');
  check(P.cleanNoteText('\u202E\u200B') === null, 'text made only of removed characters is refused');
  check(P.cleanNoteText('x y '.repeat(1000))?.text.length === 3999 && P.cleanNoteText('x y '.repeat(1000) + 'zz') === null, 'at most MAX_NOTE_CHARS (4,000) characters');
  check(P.cleanNoteText('x'.repeat(4001)) === null, 'the limit is on what was written: a 4,001-character token is refused, not shortened by its redaction and stored');
  check(P.MAX_NOTE_CHARS === 4000, 'MAX_NOTE_CHARS is 4,000 (migration 0225 says the same)');
  const s = P.cleanNoteText('Local admin password: Hunter2!x and api_key=abc123 then token: "xyz"');
  check(s && !s.text.includes('Hunter2') && !s.text.includes('abc123') && !s.text.includes('xyz') && s.redacted === 3, 'key: value and key=value credentials are [redacted] and counted', JSON.stringify(s));
  const tok = P.cleanNoteText(`bearer ${'A'.repeat(48)} and a path C:\\Users\\alice\\Desktop`);
  check(tok && !tok.text.includes('A'.repeat(48)) && !tok.text.includes('alice') && tok.redacted === 2, 'long opaque tokens and user-profile paths are redacted', JSON.stringify(tok));
  const pre = P.cleanNoteText('already [redacted] here');
  check(pre && pre.redacted === 0, 'a [redacted] the person typed is not counted as a redaction');
  const blank = P.cleanNoteText('a\n\n\n\n\n\nb   \nc');
  check(blank && blank.text === 'a\n\n\nb\nc', 'runs of blank lines are capped and trailing spaces dropped', JSON.stringify(blank));
  check(P.NoteInput.safeParse({ body: 'x', extra: 1 }).success === false && P.NoteInput.safeParse({ body: 'x', mentions: Array(11).fill('abcdefgh12') }).success === false
    && P.NoteInput.safeParse({ body: 'x', kind: 'other' }).success === false && P.NoteInput.safeParse({ body: 'x', kind: 'handoff', mentions: ['abcdefgh12'], parentId: 'abcdefgh12' }).success === true,
  'NoteInput is strict: no unknown field, at most ten mentions, kind note or handoff');
  check(P.RevisionInput.safeParse({ body: 'x', kind: 'note' }).success === false && P.HeartbeatInput.safeParse({ typing: true }).success === false && P.HeartbeatInput.safeParse({}).success === true,
    'RevisionInput carries only body; a heartbeat carries no fields at all (nothing per keystroke to report)');
}

section('Names: a name, else the address, one line');
check(P.personName({ firstName: 'Ada', lastName: 'Lovelace', email: 'a@x.test' }) === 'Ada Lovelace', 'first and last name');
check(P.personName({ firstName: null, lastName: '', email: 'tech@x.test' }) === 'tech@x.test', 'the address when there is no name');
check(P.personName(null) === 'A deleted account', 'a deleted author');
check(P.personName({ firstName: 'Eve\nInjected: header', lastName: null, email: 'e@x.test' }) === 'Eve Injected: header', 'a name is one line');

section('The side rule');
check(P.isMspSide({ isPlatformAdmin: true }) && P.isMspSide({ isPlatformAdmin: false, technician: { businessId: 'b' } }) && !P.isMspSide({ isPlatformAdmin: false, technician: null }), 'the MSP side is a Platform Admin or someone acting through a technician assignment');

section('Presence: bounded, expiring, never you, filtered by the side rule');
{
  check(P.HEARTBEAT_SECONDS === 30 && P.PRESENCE_TTL_MS === 75_000 && P.MIN_WRITE_MS === 20_000, 'heartbeat 30 s, TTL 75 s, at most one write per 20 s');
  check(P.PRESENCE_TTL_MS > 2 * P.HEARTBEAT_SECONDS * 1000 && P.MIN_WRITE_MS < P.HEARTBEAT_SECONDS * 1000, 'the TTL outlives two heartbeats (one lost request does not drop someone), and the write limit never skips a regular heartbeat');
  check(P.PRESENCE_KEEP_MS >= P.PRESENCE_TTL_MS * 2 && P.PRESENCE_SWEEP_MS <= P.PRESENCE_KEEP_MS && P.MAX_PRESENT_DEVICES === 25, 'the sweep keeps rows past the TTL only, runs inside the keep window; 25 devices per person at once');
  const people = new Map([['me', { id: 'me', firstName: 'Me', lastName: null, email: 'me@x' }], ['ann', { id: 'ann', firstName: 'Ann', lastName: null, email: 'a@x' }], ['bob', { id: 'bob', firstName: 'Bob', lastName: null, email: 'b@x' }], ['cyd', { id: 'cyd', firstName: 'Cyd', lastName: null, email: 'c@x' }]]);
  const rows = [
    { userId: 'me', startedAt: at(60_000), lastSeenAt: at(1000) },
    { userId: 'bob', startedAt: at(300_000), lastSeenAt: at(10_000) },
    { userId: 'ann', startedAt: at(300_000), lastSeenAt: at(P.PRESENCE_TTL_MS + 1) },
  ];
  const sessions = [
    { technicianId: 'cyd', status: 'SESSION_STARTED', at: at(5 * 60_000) },
    { technicianId: 'ann', status: 'SESSION_COMPLETED', at: at(60_000) },
    { technicianId: 'ann', status: 'CLIENT_OPENED', at: at(P.SESSION_RECENT_MS + 1) },
    { technicianId: 'me', status: 'CLIENT_OPENED', at: at(60_000) },
  ];
  const v = P.presenceView({ me: 'me', now: NOW, rows, sessions, people, mayShow: () => true });
  check(v.others.map((o) => o.name).join(',') === 'Bob,Cyd', 'others: Bob viewing, Cyd in a session; Ann past the TTL and her sessions ended or old; never me', JSON.stringify(v.others));
  check(v.others.find((o) => o.name === 'Cyd').activities[0].label === 'Remote session: connection confirmed' && v.others.find((o) => o.name === 'Bob').activities[0].kind === 'viewing', 'each activity says what it is');
  check(v.you.activities.length === 1 && v.you.activities[0].kind === 'remote_session' && v.you.activities[0].label === 'Remote session: client opened', 'your own open session is said, your own page view is not');
  check(v.heartbeatSeconds === 30 && v.ttlSeconds === 75, 'the view carries the heartbeat and TTL');
  const hidden = P.presenceView({ me: 'me', now: NOW, rows, sessions, people, mayShow: (u) => u === 'bob' });
  check(hidden.others.map((o) => o.name).join(',') === 'Bob', 'the side rule hides who it should (Cyd is not shown)');
  const unknown = P.presenceView({ me: 'me', now: NOW, rows: [{ userId: 'zed', startedAt: at(1), lastSeenAt: at(1) }], sessions: [], people, mayShow: () => true });
  check(unknown.others[0].name === 'A deleted account', 'a row whose person is gone reads as a deleted account, never an id');
  const twice = P.presenceView({ me: 'me', now: NOW, rows: [], sessions: [{ technicianId: 'cyd', status: 'SESSION_STARTED', at: at(1000) }, { technicianId: 'cyd', status: 'CLIENT_OPENED', at: at(2000) }], people, mayShow: () => true });
  check(twice.others[0].activities.length === 1 && twice.others[0].activities[0].state === 'SESSION_STARTED', 'one session per person, the newest');
  check(JSON.stringify(P.SESSION_ON_DEVICE) === JSON.stringify(['CLIENT_OPENED', 'SESSION_STARTED']), 'only an opened client or a confirmed connection counts as on the device (never a launch, never an ended one)');
  // 0.301 (ra.presence-other-sessions): terminals, file transfers and MSA sessions.
  const later = new Date(NOW + 60_000), gone = new Date(NOW - 1);
  const work = [
    { userId: 'bob', kind: 'terminal', label: 'Background terminal (PowerShell)', since: at(120_000), until: later },
    { userId: 'bob', kind: 'terminal', label: 'Background terminal (cmd)', since: at(60_000), until: later },
    { userId: 'cyd', kind: 'file_transfer', label: 'File transfer to the device', since: at(30_000), until: later },
    { userId: 'ann', kind: 'msa_session', label: 'Managed Secure Access session: connected', since: at(30_000), until: gone },
    { userId: 'me', kind: 'msa_session', label: 'Managed Secure Access session: ready', since: at(10_000), until: later },
    { userId: 'zed', kind: 'something_else', label: 'x', since: at(1), until: later },
  ];
  const w = P.presenceView({ me: 'me', now: NOW, rows: [], sessions: [], people, mayShow: () => true, work });
  const acts = (n) => (w.others.find((o) => o.name === n)?.activities ?? []).map((a) => `${a.kind}:${a.label}`);
  check(JSON.stringify(acts('Bob')) === JSON.stringify(['terminal:Background terminal (PowerShell)']) && JSON.stringify(acts('Cyd')) === JSON.stringify(['file_transfer:File transfer to the device']),
    'a terminal and a file transfer are shown, one per person and kind (the oldest still in use)', JSON.stringify(w.others));
  check(!w.others.some((o) => o.name === 'Ann') && !w.others.some((o) => o.activities.some((a) => a.kind === 'something_else')), 'one past its hard limit, or of an unknown kind, is not shown');
  check(w.you.activities.length === 1 && w.you.activities[0].kind === 'msa_session', 'your own work on the device is said to you');
  check(P.presenceView({ me: 'me', now: NOW, rows: [], sessions: [], people, mayShow: (u) => u === 'cyd', work }).others.map((o) => o.name).join() === 'Cyd', 'the side rule applies to the other work too');
  check(JSON.stringify(P.OTHER_WORK_KINDS) === JSON.stringify(['terminal', 'file_transfer', 'msa_session']), 'three kinds of other work');
}

section('Threads');
check(P.replyAllowed({ endpointId: 'e1', alertId: null, parentId: null }, { endpointId: 'e1', alertId: null }), 'a reply to a root of the same device');
check(!P.replyAllowed({ endpointId: 'e1', alertId: null, parentId: 'r' }, { endpointId: 'e1', alertId: null }), 'never a reply to a reply (one level)');
check(!P.replyAllowed({ endpointId: 'e2', alertId: null, parentId: null }, { endpointId: 'e1', alertId: null }) && !P.replyAllowed({ endpointId: null, alertId: 'a1', parentId: null }, { endpointId: 'e1', alertId: null }), 'never across devices or from an alert to a device');
check(!P.replyAllowed(null, { endpointId: 'e1', alertId: null }), 'a parent the caller cannot read is not a parent');
check(P.MAX_REVISIONS === 20 && P.MAX_MENTIONS === 10, 'at most 20 versions and 10 mentions');

section('The mention mail: who and where, never the note');
{
  const m = P.mentionMail({ author: 'Ann\r\nBcc: evil@x.test', where: 'device', name: 'FRONT-DESK\nX', business: 'Acme', link: 'https://console.example.com/endpoints/abc?tab=handoff' });
  check(!m.subject.includes('\n') && !m.subject.includes('\r') && m.subject.startsWith('Ann Bcc: evil@x.test mentioned you on device FRONT-DESK X'), 'the subject is one line', JSON.stringify(m.subject));
  check(m.text.includes('Device:    FRONT-DESK X') && m.text.includes('Customer:  Acme') && m.text.includes('Open it:   https://console.example.com/endpoints/abc?tab=handoff') && /does not carry the note/.test(m.text), 'the body names the device, the customer and the link, and says the note is not in it');
  const a = P.mentionMail({ author: 'Ann', where: 'alert', name: 'Disk C: low', business: null, link: 'https://c.example.com/alerts?alert=x' });
  check(a.subject === 'Ann mentioned you on alert Disk C: low' && !a.text.includes('Customer:'), 'an alert mail; no customer line without one');
}

section('The console and the database agree');
{
  const bar = readFileSync(join(ROOT, 'apps', 'web', 'components', 'collaboration', 'presence-bar.tsx'), 'utf8');
  check(/export const HEARTBEAT_SECONDS = 30;/.test(bar) && /refetchInterval: HEARTBEAT_SECONDS \* 1000,/.test(bar) && /refetchIntervalInBackground: false,/.test(bar), 'the console sends one heartbeat per 30 s, and none from a hidden tab');
  check(!/onKey|onInput|onChange|onMouse|onScroll|keydown|mousemove/.test(bar), 'the presence bar listens to no keystroke, pointer or scroll');
  const sql = readFileSync(join(API, 'prisma', 'migrations', '0225_technician_collaboration', 'migration.sql'), 'utf8');
  check(/CHECK \(char_length\("body"\) BETWEEN 1 AND 4000 AND "body" !~ E'\[\\\\x01-\\\\x08\\\\x0B-\\\\x1F\\\\x7F\]'\)/.test(sql), 'the database refuses a revision over 4,000 characters or with a control character');
  check(/CHECK \(\("endpointId" IS NULL\) <> \("alertId" IS NULL\)\)/.test(sql) && /CHECK \("revision" BETWEEN 1 AND 20\)/.test(sql), 'a note is on exactly one of a device or an alert; at most 20 versions');
  check(/CREATE TRIGGER "HandoffNote_append_only" BEFORE UPDATE OR DELETE ON "HandoffNote"/.test(sql) && /CREATE TRIGGER "HandoffNoteRevision_append_only" BEFORE UPDATE OR DELETE ON "HandoffNoteRevision"/.test(sql)
    && /IF pg_trigger_depth\(\) <= 1 THEN/.test(sql) && /IF NEW\."authorId" IS NULL AND \(to_jsonb\(NEW\) - 'authorId'\) = \(to_jsonb\(OLD\) - 'authorId'\) THEN/.test(sql), 'notes and revisions are append-only in the database: no update but nulling the author, no delete but a cascade');
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);

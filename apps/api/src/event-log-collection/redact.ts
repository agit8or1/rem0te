/**
 * Security log redaction for event log collection (0.316, §327,
 * mon.event-log-collection; the owner's decision of 2026-12-28).
 *
 * The owner asked that collected Security log events be redacted on the
 * device and again on the server, "using the same redaction the existing
 * event-monitor and fetch paths use. If none exists, build one and test it."
 * None exists: the event monitor (0.29) and the Event logs tab's fetch
 * (EVENT_LOG_QUERY) only clamp lengths. So this is that redaction, built once
 * and run in both places from ONE table:
 *
 *   - redactSecurityEvent() runs it on the server (EventCollectionService);
 *   - psRedactFunction() turns the same table into the PowerShell function
 *     the heartbeat's collection block runs on the device
 *     (agent-block.ts). Each rule is written in the common subset of
 *     JavaScript and .NET regular expressions (no \b, \s, \d or \w, whose
 *     meaning differs between the two), so the two copies do the same thing;
 *     scripts/unit-event-log-collection.mjs runs both on the same inputs and
 *     compares them, byte for byte, under pwsh.
 *
 * It starts from the action logs' rules (actions/logs.ts redactLog: control
 * characters, user-profile paths, long opaque tokens, key=value credentials)
 * and adds what a Security log entry carries: the value of every account,
 * domain, SID, logon id, workstation and network address field, domain SIDs,
 * e-mail addresses and IPv4 addresses anywhere in the text. A field whose
 * value is "-" (none) is left as it is. What remains: the event's shape
 * (which fields, logon type, status codes, process names outside a user
 * profile). Plain module, no imports: windows-script.ts and the unit test
 * read it directly.
 */

export interface RedactionRule {
  /** What the rule is for, for the docs and the test. */
  name: string;
  /** The pattern, in the JavaScript/.NET common subset. */
  source: string;
  /** i (any case) and/or m (^ and $ at each line); g is always applied. */
  flags: '' | 'i' | 'm' | 'im';
  replace: string;
}

/** The Security log field labels whose values name a person, a computer or an address. */
export const SECURITY_FIELDS = [
  'Account Name', 'Account Domain', 'Security ID', 'Logon ID', 'Linked Logon ID', 'Logon GUID',
  'Network Account Name', 'Network Account Domain', 'Workstation Name', 'Source Workstation',
  'Source Network Address', 'Source Address', 'Destination Address', 'Network Address', 'Client Address',
  'Client Name', 'Caller Computer Name', 'Calling Station ID', 'User Name', 'User Principal Name',
  'SAM Account Name', 'Display Name', 'Home Directory', 'Profile Path', 'Old Account Name',
  'New Account Name', 'Target Server Name', 'Member Name', 'Member ID',
] as const;

export const SECURITY_REDACTIONS: readonly RedactionRule[] = [
  // Line separators JavaScript treats as line ends and .NET does not: one space, so ^ and $ mean the same in both.
  { name: 'line separators', source: '[\\u2028\\u2029\\u0085]', flags: '', replace: ' ' },
  { name: 'CRLF', source: '\\r\\n', flags: '', replace: '\\n' },
  { name: 'control characters', source: '[\\x00-\\x08\\x0b-\\x1f\\x7f]', flags: '', replace: ' ' },
  {
    name: 'Security log fields',
    source: `^([ \\t]*(?:${SECURITY_FIELDS.join('|')})[ \\t]*:[ \\t]*)(?!-[ \\t]*$)[^ \\t\\n][^\\n]*`,
    flags: 'im', replace: '$1[redacted]',
  },
  {
    name: 'key=value credentials',
    source: `(?<![A-Za-z0-9_])(password|passwd|pwd|secret|token|api[_-]?key|authorization)(["']?[ \\t]*[:=][ \\t]*)((?:Bearer|Basic)[ \\t]+[^ \\t\\n]+|"[^"\\n]*"|'[^'\\n]*'|[^ \\t\\n]+)`,
    flags: 'i', replace: '$1$2[redacted]',
  },
  { name: 'user-profile paths', source: `[A-Za-z]:\\\\(?:Users|Documents and Settings)\\\\[^\\\\ \\t\\n"'<>|]+`, flags: 'i', replace: '%USERPROFILE%' },
  { name: 'long opaque tokens', source: '(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{40,}={0,2}', flags: '', replace: '[redacted]' },
  { name: 'domain and local account SIDs', source: '(?<![A-Za-z0-9-])S-1-5-21(?:-[0-9]{1,10}){1,5}', flags: 'i', replace: '[redacted-sid]' },
  { name: 'e-mail addresses', source: '(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63}){1,8}', flags: '', replace: '[redacted-email]' },
  { name: 'IPv4 addresses', source: '(?<![0-9.])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9]|\\.[0-9])', flags: '', replace: '[redacted-ip]' },
];

/** The most characters of a message kept, before and after redaction (the fetch path's limit). */
export const MESSAGE_MAX = 2000;

// eslint-disable-next-line security/detect-non-literal-regexp -- the sources are the constant table above, never input
const COMPILED = SECURITY_REDACTIONS.map((r) => ({ re: new RegExp(r.source, `g${r.flags}`), replace: r.replace === '\\n' ? '\n' : r.replace }));

/** Redact one Security log message. Total: any string in, at most MESSAGE_MAX characters out. */
export function redactSecurityEvent(s: string | null | undefined): string {
  if (!s) return '';
  let t = s.length > MESSAGE_MAX ? s.slice(0, MESSAGE_MAX) : s;
  for (const r of COMPILED) t = t.replace(r.re, r.replace);
  return t.length > MESSAGE_MAX ? t.slice(0, MESSAGE_MAX) : t;
}

/** A PowerShell single-quoted literal. */
const psq = (s: string) => `'${s.replace(/'/g, "''")}'`;

/**
 * The same table as a Windows PowerShell 5.1 function. Each rule is one
 * `-creplace` (case-sensitive unless the rule's inline (?i) says otherwise),
 * with the flags as inline options and the replacement single-quoted, so
 * `$1` is the regex group and never a PowerShell variable.
 */
export function psRedactFunction(): string {
  const lines = SECURITY_REDACTIONS.map((r) => {
    const pat = (r.flags ? `(?${r.flags})` : '') + r.source;
    const rep = r.replace === '\\n' ? '[string][char]10' : psq(r.replace);
    return `    $s = $s -creplace ${psq(pat)}, ${rep}`;
  });
  return [
    'function Protect-Rem0teEventText([string]$s) {',
    '    if (-not $s) { return \'\' }',
    `    if ($s.Length -gt ${MESSAGE_MAX}) { $s = $s.Substring(0, ${MESSAGE_MAX}) }`,
    ...lines,
    `    if ($s.Length -gt ${MESSAGE_MAX}) { $s = $s.Substring(0, ${MESSAGE_MAX}) }`,
    '    return $s',
    '}',
  ].join('\n');
}

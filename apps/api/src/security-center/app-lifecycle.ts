/**
 * Installed-application lifecycle: end of support (0.242, sec.app-lifecycle,
 * §238; the rules in words: docs/vulnerabilities.md, "Application end of
 * support").
 *
 * Pure: no import, no clock (every time is epoch milliseconds passed in), no
 * database, no network. The unit test (scripts/unit-app-lifecycle.mjs) runs
 * exactly what the API runs.
 *
 * A bundled, curated table, never fetched at runtime: for each product, the
 * date its vendor says a release line stops receiving security fixes, the
 * vendor's own https page that says so, and the day the date was checked
 * against that page. It is matched against the software inventory the agent
 * already reports (EndpointInventory.software: a name, a version and a
 * publisher, 0.29 on Windows); nothing new is collected.
 *
 * Rules, each enforced below and checked by §238:
 *
 *   - **Only what a vendor publishes.** A product is in the table only when
 *     its vendor publishes an end-of-support date per release line on a page
 *     of its own. Adobe Acrobat and Reader (the vendor's matrix refused an
 *     automated read when the table was checked), Java (Oracle's dates are
 *     paid-support tiers given to the month; Temurin's are "at least"),
 *     Microsoft 365 Apps (a servicing channel, not a dated version) and
 *     7-Zip (no published policy) are left out, and so are Unknown.
 *   - **Unknown is never "supported".** A program the table does not
 *     recognise is not in the result at all (it is counted as not in the
 *     catalog); a recognised product on a line the table does not list (a
 *     release newer or older than the table) is `unknown`. Only a line with
 *     a sourced date still in the future is `supported`, and only until
 *     LIFECYCLE_SOON_DAYS before it ends.
 *   - **A stale table is trusted for nothing.** More than a year after
 *     LIFECYCLE_TABLE_REVIEWED every match is `unknown`, as the Windows
 *     end-of-servicing table does (diagnostics-catalog/interpret.ts).
 *   - **Upstream dates are not a distribution's.** A Linux distribution
 *     backports security fixes to the Python, Node.js or PHP it ships long
 *     after the upstream end of life, so the table applies to Windows only;
 *     Linux and macOS computers are `not_assessed`, said in words.
 *   - **Month precision is kept.** Python gives future ends as a month; a
 *     line ending "2027-10" is `ending` from 90 days before 2027-10-01 and
 *     `ended` only once October 2027 is over.
 *
 * End of support says that the vendor stops fixing the line; it is not a
 * vulnerability finding, and paid extended support (Microsoft's ESUs) cannot
 * be seen from here, so an ended line says so in its detail.
 */

export const LIFECYCLE_VERSION = 1;
/** The day every date below was last checked against its source. */
export const LIFECYCLE_TABLE_REVIEWED = '2026-12-20';
/** A line ending within this many days is `ending`. */
export const LIFECYCLE_SOON_DAYS = 90;
/** A table older than this is not trusted to say anything is supported (the OS table's year). */
export const LIFECYCLE_TABLE_MAX_AGE_DAYS = 365;
/** A software inventory older than this is stale: three missed six-hourly passes and more (as vuln-apps.ts). */
export const LIFECYCLE_INVENTORY_STALE_MS = 36 * 3_600_000;
/** Programs read from one stored inventory (the server keeps at most 500). */
export const LIFECYCLE_PER_DEVICE_MAX = 500;

const DAY = 86_400_000;

/** `YYYY-MM-DD`, the last day covered; or `YYYY-MM` where the vendor gives only the month. */
export const LIFECYCLE_DATE_RE = /^20[0-9]{2}-(0[1-9]|1[0-2])(-(0[1-9]|[12][0-9]|3[01]))?$/;

export interface LifecycleLine {
  /** The release line as read from the program: `3.11`, `20`, `2016`. */
  line: string;
  /** The vendor's name for it. */
  label: string;
  /** The last day of security fixes (see LIFECYCLE_DATE_RE). */
  endsOn: string;
  /** The vendor page for this line, when it is not the product's page. */
  source?: string;
}

export interface LifecycleProduct {
  id: string;
  vendor: string;
  product: string;
  /** The vendor's own page with the dates (https). */
  source: string;
  /** The day the dates were checked against `source` (and each line's own). */
  checked: string;
  /** Where the dates apply. Windows only: see "Upstream dates are not a distribution's". */
  platforms: readonly 'windows'[];
  /**
   * The program's display name. A capture group, when there is one, is the
   * line (a year, or a version read from the name); otherwise the line is read
   * from the inventory's version.
   */
  name: RegExp;
  /** How many dotted parts of the version are the line: 2 for `3.11`, 1 for `20`. Ignored when `name` captures it. */
  lineParts: 1 | 2;
  lines: readonly LifecycleLine[];
  /** Said with every match: what the date means for this product. */
  note: string;
}

// ── The table ───────────────────────────────────────────────────────────────
//
// Microsoft's lifecycle pages give each end as an instant early the next
// morning (6:59:59 AM Pacific); the date here is the last day covered, as in
// the Windows table (Windows 10 22H2: 2025-10-14). Every date below was read
// from its source on LIFECYCLE_TABLE_REVIEWED. Change a date only with its
// source open, and move `checked` and LIFECYCLE_TABLE_REVIEWED with it.

const MS = 'https://learn.microsoft.com/en-us/lifecycle/products/';
const CHECKED = LIFECYCLE_TABLE_REVIEWED;

export const LIFECYCLE_CATALOG: readonly LifecycleProduct[] = [
  {
    id: 'microsoft-office', vendor: 'Microsoft', product: 'Office (perpetual)',
    source: `${MS}microsoft-office-2016`, checked: CHECKED, platforms: ['windows'],
    // "Microsoft Office Professional Plus 2016", "Microsoft Office LTSC Professional Plus 2021", "Microsoft Office Home and Business 2019 - en-us".
    // Not "Microsoft 365 Apps …" (a channel, not a dated version), nor Visio or Project (their own lifecycles), nor proofing or language packs.
    // eslint-disable-next-line security/detect-unsafe-regex -- anchored, literal alternatives and bounded digit counts, no nested quantifier
    name: /^Microsoft Office (?:LTSC )?(?:Professional Plus |Professional |Standard |Home and Business |Home and Student |Home & Business |Home |Personal )?(2010|2013|2016|2019|2021|2024)(?: - [a-z]{2}-[a-z]{2})?$/i,
    lineParts: 1,
    lines: [
      { line: '2010', label: 'Office 2010', endsOn: '2020-10-13', source: `${MS}microsoft-office-2010` },
      { line: '2013', label: 'Office 2013', endsOn: '2023-04-11', source: `${MS}microsoft-office-2013` },
      { line: '2016', label: 'Office 2016', endsOn: '2025-10-14', source: `${MS}microsoft-office-2016` },
      { line: '2019', label: 'Office 2019', endsOn: '2025-10-14', source: `${MS}microsoft-office-2019` },
      // Office 2021 (retail) and Office LTSC 2021 (volume) end the same day.
      { line: '2021', label: 'Office 2021 / LTSC 2021', endsOn: '2026-10-13', source: `${MS}office-2021` },
      // Office 2024 (retail) and Office LTSC 2024 (volume) end the same day.
      { line: '2024', label: 'Office 2024 / LTSC 2024', endsOn: '2029-10-09', source: `${MS}office-ltsc-2024` },
    ],
    note: 'Perpetual Office gets security updates until this date and none after.',
  },
  {
    id: 'microsoft-sql-server', vendor: 'Microsoft', product: 'SQL Server',
    source: 'https://learn.microsoft.com/en-us/sql/sql-server/end-of-support/sql-server-end-of-support-overview', checked: CHECKED, platforms: ['windows'],
    // The instance's own entry ("Microsoft SQL Server 2019 (64-bit)") and Express LocalDB; not the shared client components a newer product installs.
    name: /^Microsoft SQL Server (2012|2014|2016|2017|2019|2022|2025) (?:\((?:64|32)-bit\)|Express LocalDB)$/i,
    lineParts: 1,
    lines: [
      { line: '2012', label: 'SQL Server 2012', endsOn: '2022-07-12', source: `${MS}microsoft-sql-server-2012` },
      { line: '2014', label: 'SQL Server 2014', endsOn: '2024-07-09', source: `${MS}sql-server-2014` },
      { line: '2016', label: 'SQL Server 2016', endsOn: '2026-07-14', source: `${MS}sql-server-2016` },
      { line: '2017', label: 'SQL Server 2017', endsOn: '2027-10-12', source: `${MS}sql-server-2017` },
      { line: '2019', label: 'SQL Server 2019', endsOn: '2030-01-08', source: `${MS}sql-server-2019` },
      { line: '2022', label: 'SQL Server 2022', endsOn: '2033-01-11', source: `${MS}sql-server-2022` },
      { line: '2025', label: 'SQL Server 2025', endsOn: '2036-01-06', source: `${MS}sql-server-2025` },
    ],
    note: 'Extended support ends on this date. Extended Security Updates, bought separately, cannot be seen from here.',
  },
  {
    id: 'microsoft-dotnet', vendor: 'Microsoft', product: '.NET (Core)',
    source: 'https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core', checked: CHECKED, platforms: ['windows'],
    // "Microsoft .NET Runtime - 8.0.11 (x64)", "Microsoft Windows Desktop Runtime - 6.0.36 (x64)", "Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)",
    // "Microsoft .NET Core Runtime - 3.1.32 (x64)". The line is read from the name: the version column of these packages is not the runtime's.
    // Not the .NET Framework (a component of Windows) and not the SDKs (a developer tool on a feature band).
    name: /^Microsoft (?:\.NET(?: Core)? Runtime|Windows Desktop Runtime|ASP\.NET Core)(?: -)? ([0-9]{1,2}\.[0-9]{1,2})\.[0-9]{1,4}\b/,
    lineParts: 2,
    lines: [
      { line: '2.1', label: '.NET Core 2.1', endsOn: '2021-08-21' },
      { line: '3.1', label: '.NET Core 3.1', endsOn: '2022-12-13' },
      { line: '5.0', label: '.NET 5', endsOn: '2022-05-10' },
      { line: '6.0', label: '.NET 6', endsOn: '2024-11-12' },
      { line: '7.0', label: '.NET 7', endsOn: '2024-05-14' },
      { line: '8.0', label: '.NET 8', endsOn: '2026-11-10' },
      { line: '9.0', label: '.NET 9', endsOn: '2026-11-10' },
      { line: '10.0', label: '.NET 10', endsOn: '2028-11-14' },
    ],
    note: 'The runtime gets no security fixes after this date; an application that ships with it keeps running on it.',
  },
  {
    id: 'python', vendor: 'Python Software Foundation', product: 'Python',
    source: 'https://devguide.python.org/versions/', checked: CHECKED, platforms: ['windows'],
    // The python.org installer's entry, "Python 3.11.4 (64-bit)"; not its "Core Interpreter", "Launcher" or "pip Bootstrap" parts.
    // eslint-disable-next-line security/detect-unsafe-regex -- anchored, literal alternatives and bounded digit counts, no nested quantifier
    name: /^Python ([0-9]\.[0-9]{1,2})\.[0-9]{1,3}(?:(?:a|b|rc)[0-9]{1,2})? \((?:64-bit|32-bit|ARM64)\)$/,
    lineParts: 2,
    lines: [
      { line: '2.7', label: 'Python 2.7', endsOn: '2020-01-01' },
      { line: '3.5', label: 'Python 3.5', endsOn: '2020-09-30' },
      { line: '3.6', label: 'Python 3.6', endsOn: '2021-12-23' },
      { line: '3.7', label: 'Python 3.7', endsOn: '2023-06-27' },
      { line: '3.8', label: 'Python 3.8', endsOn: '2024-10-07' },
      { line: '3.9', label: 'Python 3.9', endsOn: '2025-10-31' },
      { line: '3.10', label: 'Python 3.10', endsOn: '2026-10-01' },
      { line: '3.11', label: 'Python 3.11', endsOn: '2027-10' },
      { line: '3.12', label: 'Python 3.12', endsOn: '2028-10' },
      { line: '3.13', label: 'Python 3.13', endsOn: '2029-10' },
      { line: '3.14', label: 'Python 3.14', endsOn: '2030-10' },
      { line: '3.15', label: 'Python 3.15', endsOn: '2031-10' },
    ],
    note: 'The Python core team stops releasing security fixes for the branch on this date.',
  },
  {
    id: 'nodejs', vendor: 'OpenJS Foundation', product: 'Node.js',
    source: 'https://github.com/nodejs/Release', checked: CHECKED, platforms: ['windows'],
    // The Windows installer's entry is "Node.js" with the version in its own column.
    name: /^Node\.js$/,
    lineParts: 1,
    lines: [
      { line: '12', label: 'Node.js 12', endsOn: '2022-04-30' },
      { line: '14', label: 'Node.js 14', endsOn: '2023-04-30' },
      { line: '16', label: 'Node.js 16', endsOn: '2023-09-11' },
      { line: '17', label: 'Node.js 17', endsOn: '2022-06-01' },
      { line: '18', label: 'Node.js 18', endsOn: '2025-04-30' },
      { line: '19', label: 'Node.js 19', endsOn: '2023-06-01' },
      { line: '20', label: 'Node.js 20', endsOn: '2026-04-30' },
      { line: '21', label: 'Node.js 21', endsOn: '2024-06-01' },
      { line: '22', label: 'Node.js 22', endsOn: '2027-04-30' },
      { line: '23', label: 'Node.js 23', endsOn: '2025-06-01' },
      { line: '24', label: 'Node.js 24', endsOn: '2028-04-30' },
      { line: '25', label: 'Node.js 25', endsOn: '2026-06-01' },
      { line: '26', label: 'Node.js 26', endsOn: '2029-04-30' },
    ],
    note: 'The Node.js release line reaches end-of-life on this date and gets no further security releases.',
  },
  {
    id: 'php', vendor: 'The PHP Group', product: 'PHP',
    source: 'https://www.php.net/supported-versions.php', checked: CHECKED, platforms: ['windows'],
    // An installer that registers "PHP 8.2.10" (PHP for Windows is usually unzipped and then does not appear at all).
    name: /^PHP ([0-9]\.[0-9])\.[0-9]{1,3}\b/,
    lineParts: 2,
    lines: [
      { line: '5.6', label: 'PHP 5.6', endsOn: '2018-12-31', source: 'https://www.php.net/eol.php' },
      { line: '7.0', label: 'PHP 7.0', endsOn: '2019-01-10', source: 'https://www.php.net/eol.php' },
      { line: '7.1', label: 'PHP 7.1', endsOn: '2019-12-01', source: 'https://www.php.net/eol.php' },
      { line: '7.2', label: 'PHP 7.2', endsOn: '2020-11-30', source: 'https://www.php.net/eol.php' },
      { line: '7.3', label: 'PHP 7.3', endsOn: '2021-12-06', source: 'https://www.php.net/eol.php' },
      { line: '7.4', label: 'PHP 7.4', endsOn: '2022-11-28', source: 'https://www.php.net/eol.php' },
      { line: '8.0', label: 'PHP 8.0', endsOn: '2023-11-26', source: 'https://www.php.net/eol.php' },
      { line: '8.1', label: 'PHP 8.1', endsOn: '2025-12-31', source: 'https://www.php.net/eol.php' },
      { line: '8.2', label: 'PHP 8.2', endsOn: '2026-12-31' },
      { line: '8.3', label: 'PHP 8.3', endsOn: '2027-12-31' },
      { line: '8.4', label: 'PHP 8.4', endsOn: '2028-12-31' },
      { line: '8.5', label: 'PHP 8.5', endsOn: '2029-12-31' },
    ],
    note: 'The PHP Group stops security support for the branch on this date.',
  },
];

// ── Matching ────────────────────────────────────────────────────────────────

export const LIFECYCLE_STATES = ['ended', 'ending', 'supported', 'unknown'] as const;
export type LifecycleState = (typeof LIFECYCLE_STATES)[number];
export const LIFECYCLE_STATE_LABEL: Readonly<Record<LifecycleState, string>> = {
  ended: 'End of support',
  ending: `Ends within ${LIFECYCLE_SOON_DAYS} days`,
  supported: 'Supported (vendor date)',
  unknown: 'Unknown',
};

export interface LifecycleMatch {
  productId: string;
  vendor: string;
  product: string;
  /** The program as the inventory names it. */
  name: string;
  version: string | null;
  line: string | null;
  label: string | null;
  state: LifecycleState;
  endsOn: string | null;
  /** `day`, or `month` where the vendor gives only the month. */
  precision: 'day' | 'month' | null;
  daysLeft: number | null;
  source: string;
  checked: string;
  detail: string;
}

/** The first and last instant a date covers: a day, or a whole month. */
export function dateSpan(endsOn: string): { first: number; last: number; precision: 'day' | 'month' } | null {
  if (!LIFECYCLE_DATE_RE.test(endsOn)) return null;
  const [y, m, d] = endsOn.split('-').map(Number);
  if (d === undefined) return { first: Date.UTC(y, m - 1, 1), last: Date.UTC(y, m, 1) - 1, precision: 'month' };
  const first = Date.UTC(y, m - 1, d);
  if (new Date(first).getUTCDate() !== d) return null; // 2026-02-30
  return { first, last: first + DAY - 1, precision: 'day' };
}

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
/** The date in words: `2026-10-13`, or `October 2027` for a month. */
export function dateText(endsOn: string): string {
  const s = dateSpan(endsOn);
  if (!s) return endsOn;
  return s.precision === 'month' ? `${MONTHS[new Date(s.first).getUTCMonth()]} ${new Date(s.first).getUTCFullYear()}` : endsOn;
}

/** Whether the table is too old to trust at `now`. */
export function tableStale(now: number, reviewed = LIFECYCLE_TABLE_REVIEWED): boolean {
  return now - Date.parse(`${reviewed}T00:00:00Z`) > LIFECYCLE_TABLE_MAX_AGE_DAYS * DAY;
}

/** The release line of `version`: its first `parts` numeric parts, or null when it has none. */
export function lineOf(version: unknown, parts: 1 | 2): string | null {
  if (typeof version !== 'string') return null;
  // eslint-disable-next-line security/detect-unsafe-regex -- anchored, literal alternatives and bounded digit counts, no nested quantifier
  const m = /^v?([0-9]{1,4})(?:\.([0-9]{1,4}))?/.exec(version.trim());
  if (!m) return null;
  if (parts === 1) return String(Number(m[1]));
  return m[2] === undefined ? null : `${Number(m[1])}.${Number(m[2])}`;
}

/** The table's product for a program's name, or null (not in the catalog). */
export function productFor(name: string, catalog: readonly LifecycleProduct[] = LIFECYCLE_CATALOG): LifecycleProduct | null {
  return catalog.find((p) => p.name.test(name)) ?? null;
}

/**
 * One program's lifecycle, or null when the catalog does not recognise it
 * (an unmatched program is never given a state, least of all "supported").
 */
export function matchProgram(program: { name?: unknown; version?: unknown }, now: number, catalog: readonly LifecycleProduct[] = LIFECYCLE_CATALOG, reviewed = LIFECYCLE_TABLE_REVIEWED): LifecycleMatch | null {
  const name = typeof program.name === 'string' ? program.name.trim().slice(0, 200) : '';
  if (!name) return null;
  const p = productFor(name, catalog);
  if (!p) return null;
  const version = typeof program.version === 'string' && program.version.trim() ? program.version.trim().slice(0, 64) : null;
  const captured = p.name.exec(name)?.[1];
  const line = captured !== undefined ? (p.lineParts === 2 ? lineOf(captured, 2) : String(captured)) : lineOf(version, p.lineParts);
  const base = { productId: p.id, vendor: p.vendor, product: p.product, name, version, line, checked: p.checked };
  const unknown = (detail: string, source = p.source): LifecycleMatch => ({ ...base, label: null, state: 'unknown', endsOn: null, precision: null, daysLeft: null, source, detail });
  if (!line) return unknown(`${p.product}: no release line could be read from "${name}"${version ? ` ${version}` : ''}.`);
  const row = p.lines.find((l) => l.line === line);
  if (!row) return unknown(`${p.product} ${line} is not in the lifecycle table checked ${p.checked}, so its end of support is unknown.`);
  const source = row.source ?? p.source;
  if (tableStale(now, reviewed)) {
    return { ...unknown(`The lifecycle table was last checked on ${reviewed}, more than a year ago, so it is not trusted to say ${row.label} is still supported.`, source), label: row.label };
  }
  const span = dateSpan(row.endsOn);
  if (!span) return { ...unknown(`${row.label} has no readable end date in the table.`, source), label: row.label };
  const when = dateText(row.endsOn);
  const out = { ...base, label: row.label, endsOn: row.endsOn, precision: span.precision, source };
  if (now > span.last) {
    return { ...out, state: 'ended', daysLeft: -Math.floor((now - span.last) / DAY), detail: `${row.label} reached end of support ${span.precision === 'month' ? 'in' : 'on'} ${when}. ${p.note}` };
  }
  const left = Math.max(0, Math.ceil((span.first - now) / DAY));
  if (left <= LIFECYCLE_SOON_DAYS) {
    return { ...out, state: 'ending', daysLeft: left, detail: `${row.label} reaches end of support ${span.precision === 'month' ? `during ${when}` : `on ${when}`}${left > 0 ? `, in ${left} day${left === 1 ? '' : 's'}` : ''}. ${p.note}` };
  }
  return { ...out, state: 'supported', daysLeft: left, detail: `${row.label} is supported until ${when}, by ${p.vendor}'s published date.` };
}

// ── Per device ──────────────────────────────────────────────────────────────

export const DEVICE_LIFECYCLE_STATES = ['ended', 'ending', 'none_found', 'unknown', 'not_assessed'] as const;
export type DeviceLifecycleState = (typeof DEVICE_LIFECYCLE_STATES)[number];
export const DEVICE_LIFECYCLE_LABEL: Readonly<Record<DeviceLifecycleState, string>> = {
  ended: 'Has applications past end of support',
  ending: `Has applications ending within ${LIFECYCLE_SOON_DAYS} days`,
  none_found: 'None found past or near end of support',
  unknown: 'Unknown',
  not_assessed: 'Not assessed',
};
export const LIFECYCLE_REASONS = ['no_inventory', 'stale_inventory', 'table_stale', 'not_windows'] as const;
export type LifecycleReason = (typeof LIFECYCLE_REASONS)[number];
export const LIFECYCLE_REASON_LABEL: Readonly<Record<LifecycleReason, string>> = {
  no_inventory: 'This device has not reported its installed software.',
  stale_inventory: `The device's software inventory is older than ${LIFECYCLE_INVENTORY_STALE_MS / 3_600_000} hours.`,
  table_stale: `The lifecycle table was last checked on ${LIFECYCLE_TABLE_REVIEWED}, more than a year ago.`,
  not_windows: 'The table holds upstream vendor dates for Windows installs. A Linux distribution or macOS package follows its own support, so it is not assessed.',
};

export const LIFECYCLE_STATEMENT =
  `End of support is the vendor's published date after which a release line gets no more security fixes, from a table bundled with Rem0te (checked ${LIFECYCLE_TABLE_REVIEWED}) for a short list of widely deployed products, each with its source. A program the table does not recognise is not assessed, and is never reported as supported; a recognised product on a line the table does not list is Unknown. It is read from the software inventory, so it is only as current as that inventory. It is not a vulnerability finding, does not see paid extended support, and is not a substitute for a vulnerability-management or EDR product.`;

/**
 * 0.251 (sec.app-lifecycle-exports, §252): the one sentence every export and
 * the PDF section carry about what this is, beside the statement above.
 */
export const LIFECYCLE_REPORTING_NOTE =
  'This is lifecycle reporting, not vulnerability management: it lists vendor end-of-support dates for recognised applications, is not a vulnerability finding, is counted in no CVE figure or score, and Unknown is never read as supported.';

export interface DeviceLifecycle {
  state: DeviceLifecycleState;
  reason: LifecycleReason | null;
  inventoryAt: number | null;
  programs: number;
  /** Programs the table does not recognise: never given a state. */
  notInCatalog: number;
  /** Every recognised program, worst first (a stale inventory's are kept but the device is Unknown). */
  matches: LifecycleMatch[];
  ended: number;
  ending: number;
}

const RANK: Readonly<Record<LifecycleState, number>> = { ended: 0, ending: 1, unknown: 2, supported: 3 };

/** The recognised programs of one stored inventory, one per name and version, worst first. */
export function lifecycleMatchesOf(software: unknown, now: number): { programs: number; notInCatalog: number; matches: LifecycleMatch[] } {
  const list = Array.isArray(software) ? software.slice(0, LIFECYCLE_PER_DEVICE_MAX) : [];
  const seen = new Set<string>();
  const matches: LifecycleMatch[] = [];
  let notInCatalog = 0;
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue;
    const m = matchProgram(raw as { name?: unknown; version?: unknown }, now);
    if (!m) { notInCatalog++; continue; }
    const k = `${m.name}\u0000${m.version ?? ''}`;
    if (seen.has(k)) continue;
    seen.add(k);
    matches.push(m);
  }
  matches.sort((a, b) => RANK[a.state] - RANK[b.state] || (a.endsOn ?? '9').localeCompare(b.endsOn ?? '9') || a.name.localeCompare(b.name));
  return { programs: list.length, notInCatalog, matches };
}

/**
 * One device's lifecycle state. Unknown is decided first (a platform the
 * table does not cover, no inventory, a stale inventory, a stale table);
 * `ended` and `ending` only after; `none_found` only last, and it says only
 * that no recognised program is past or near its end.
 */
export function deviceLifecycle(d: { platform: string | null; software: unknown; inventoryAt: number | null }, now: number): DeviceLifecycle {
  const windows = typeof d.platform === 'string' && /windows/i.test(d.platform);
  const out = (state: DeviceLifecycleState, reason: LifecycleReason | null, m = { programs: 0, notInCatalog: 0, matches: [] as LifecycleMatch[] }): DeviceLifecycle => ({
    state, reason, inventoryAt: d.inventoryAt, ...m,
    ended: m.matches.filter((x) => x.state === 'ended').length, ending: m.matches.filter((x) => x.state === 'ending').length,
  });
  if (!windows) return out('not_assessed', 'not_windows');
  if (!Array.isArray(d.software) || d.inventoryAt === null) return out('unknown', 'no_inventory');
  const m = lifecycleMatchesOf(d.software, now);
  if (now - d.inventoryAt > LIFECYCLE_INVENTORY_STALE_MS) return out('unknown', 'stale_inventory', m);
  if (tableStale(now)) return out('unknown', 'table_stale', m);
  if (m.matches.some((x) => x.state === 'ended')) return out('ended', null, m);
  if (m.matches.some((x) => x.state === 'ending')) return out('ending', null, m);
  return out('none_found', null, m);
}

/** Devices by state, and each Unknown reason. */
export function summariseLifecycle(xs: readonly DeviceLifecycle[]) {
  const by = Object.fromEntries(DEVICE_LIFECYCLE_STATES.map((s) => [s, 0])) as Record<DeviceLifecycleState, number>;
  const unknownBy = Object.fromEntries(LIFECYCLE_REASONS.map((r) => [r, 0])) as Record<LifecycleReason, number>;
  for (const x of xs) { by[x.state]++; if (x.reason && x.state === 'unknown') unknownBy[x.reason]++; }
  return { devices: xs.length, ended: by.ended, ending: by.ending, noneFound: by.none_found, unknown: by.unknown, notAssessed: by.not_assessed, unknownBy };
}

export interface LifecycleTally { productId: string; product: string; label: string; line: string; state: 'ended' | 'ending'; endsOn: string; source: string; checked: string; devices: number; names: string[] }

/**
 * The product lines past or near end of support across the devices whose
 * own state is decided (ended or ending), most urgent first. A stale
 * inventory's matches are not counted: that device is Unknown.
 */
export function tallyLifecycle(xs: readonly DeviceLifecycle[]): LifecycleTally[] {
  const rows = new Map<string, LifecycleTally & { names: string[] }>();
  for (const x of xs) {
    if (x.state !== 'ended' && x.state !== 'ending') continue;
    const counted = new Set<string>();
    for (const m of x.matches) {
      if ((m.state !== 'ended' && m.state !== 'ending') || !m.line || !m.label || !m.endsOn) continue;
      const k = `${m.productId}:${m.line}`;
      let r = rows.get(k);
      if (!r) { r = { productId: m.productId, product: m.product, label: m.label, line: m.line, state: m.state, endsOn: m.endsOn, source: m.source, checked: m.checked, devices: 0, names: [] }; rows.set(k, r); }
      if (!r.names.includes(m.name) && r.names.length < 5) r.names.push(m.name);
      if (!counted.has(k)) { counted.add(k); r.devices++; }
    }
  }
  return [...rows.values()].sort((a, b) => (a.state === b.state ? 0 : a.state === 'ended' ? -1 : 1) || a.endsOn.localeCompare(b.endsOn) || b.devices - a.devices || a.label.localeCompare(b.label));
}

/** Every catalog problem §238 and the unit test refuse: an empty list is a sound table. */
export function catalogProblems(catalog: readonly LifecycleProduct[] = LIFECYCLE_CATALOG): string[] {
  const out: string[] = [];
  const ids = new Set<string>();
  const httpsUrl = (u: unknown) => { try { return typeof u === 'string' && new URL(u).protocol === 'https:'; } catch { return false; } };
  for (const p of catalog) {
    if (ids.has(p.id)) out.push(`${p.id}: duplicate id`);
    ids.add(p.id);
    if (!httpsUrl(p.source)) out.push(`${p.id}: source is not an https URL`);
    if (!/^20[0-9]{2}-[0-9]{2}-[0-9]{2}$/.test(p.checked) || !dateSpan(p.checked)) out.push(`${p.id}: checked is not a date`);
    if (p.checked > LIFECYCLE_TABLE_REVIEWED) out.push(`${p.id}: checked after the table's review date`);
    if (!p.lines.length) out.push(`${p.id}: no lines`);
    if (p.platforms.some((x) => x !== 'windows')) out.push(`${p.id}: a platform other than Windows`);
    const lines = new Set<string>();
    for (const l of p.lines) {
      if (lines.has(l.line)) out.push(`${p.id} ${l.line}: duplicate line`);
      lines.add(l.line);
      if (!dateSpan(l.endsOn)) out.push(`${p.id} ${l.line}: endsOn "${l.endsOn}" is not a date`);
      if (l.source !== undefined && !httpsUrl(l.source)) out.push(`${p.id} ${l.line}: source is not an https URL`);
    }
  }
  return out;
}

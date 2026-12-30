/**
 * Installation health (0.319, sec.installation-health, §331;
 * docs/installation-health.md). Pure: no imports, no clock, no environment,
 * no database. The service gathers the facts and hands them in; this file
 * decides each check, masks what it shows and applies exceptions.
 *
 * Installation health is this Rem0te installation's own configuration: who
 * can sign in and with what, standing access, API keys, keys and secrets,
 * unsafe switches, the database connection, the installed version and what
 * Rem0te cannot see (its own backups, when its keys were last changed). It
 * is kept apart from endpoint compliance (the Center's findings and scores),
 * from policy scores and from customer findings: nothing here reads a
 * device, and nothing there reads this.
 *
 * Four rules:
 *   1. Unknown is never pass. A check whose source cannot be observed is
 *      `unknown` with the reason; a check that does not apply here is
 *      `not_applicable`. The two are never merged and neither is counted as
 *      passing.
 *   2. An exception keeps the real status. It is shown beside the check with
 *      its reason, owner and expiry; an excepted failure is counted as
 *      excepted, never as pass. Some checks can never be excepted.
 *   3. Observed state is masked before it leaves the service: e-mail
 *      addresses, addresses, host names, long hex or base64 values.
 *   4. Nothing here is transmitted. The service has no outbound call.
 */

export const IH_VERSION = 1;
export const IH_STATUSES = ['pass', 'fail', 'unknown', 'not_applicable', 'info'] as const;
export type IhStatus = (typeof IH_STATUSES)[number];
export const IH_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type IhSeverity = (typeof IH_SEVERITIES)[number];
export type IhScope = 'installation' | 'business';
export type IhArea = 'identity' | 'access' | 'keys' | 'configuration' | 'software' | 'backup' | 'host';

/** Days an exception may last, at most. An exception always expires. */
export const IH_EXCEPTION_MAX_DAYS = 365;
export const IH_REASON_MIN = 3;
export const IH_REASON_MAX = 300;
/** An API key unused for this long is stale (the Server security page uses the same 90 days). */
export const IH_STALE_KEY_DAYS = 90;

/** Said on the page, in the report and in every export. */
export const IH_STATEMENT =
  'Installation health is Rem0te\'s reading of this installation\'s own configuration, read only. It is not a certification, an audit opinion or evidence of compliance with any standard. Unknown means Rem0te could not observe it; not applicable means the check does not apply here; neither is counted as passing. An excepted check keeps its real status. Nothing here is sent to MSP Zero or to anyone else.';

/** What every report and export says it does not cover. */
export const IH_LIMITATIONS: readonly string[] = [
  'Read from this installation\'s database and process configuration at the time shown; it changes nothing and is not re-read by any schedule of its own.',
  'Endpoint compliance, policy scores and customer findings are reported apart, on the Security & Compliance pages.',
  'Backups of Rem0te\'s own database, and when its secrets were last changed, cannot be observed from inside Rem0te and are reported as unknown.',
  'Firewall, reverse proxy, operating system and database server settings outside Rem0te are observed only where the Server security page can read them, and only for a Platform Admin.',
  'Observed values are masked: e-mail addresses, network addresses, host names and secrets are never shown in full.',
];

export interface CheckDef {
  id: string;
  scopes: readonly IhScope[];
  area: IhArea;
  title: string;
  severity: IhSeverity;
  /** Why it matters, in one or two sentences. */
  why: string;
  steps: string;
  verification: string;
  rollback: string;
  recheck: string;
  /** Null when it may be excepted; otherwise why it never can be. */
  neverExcept: string | null;
}

const RECHECK = 'Select Recheck on this page; the reading is cached for at most 60 seconds.';

export const IH_CHECKS: readonly CheckDef[] = [
  {
    id: 'identity.mfa_coverage', scopes: ['installation', 'business'], area: 'identity', severity: 'medium',
    title: 'Accounts have multi-factor authentication',
    why: 'A password alone is enough to sign in to an account without an authenticator or passkey.',
    steps: 'Ask each listed account to add an authenticator or passkey under Account → Security, or turn on Require MFA in Settings so each one must add one at its next sign-in.',
    verification: 'The count of accounts without a second factor reaches zero.',
    rollback: 'Requiring MFA can be turned off again in Settings; an account removes a factor under Account → Security.',
    recheck: RECHECK, neverExcept: null,
  },
  {
    id: 'identity.privileged_mfa', scopes: ['installation', 'business'], area: 'identity', severity: 'critical',
    title: 'Every privileged account has multi-factor authentication',
    why: 'A Platform Admin, a break-glass account, a holder of a platform permission or a Business Owner without a second factor can be taken over with one password.',
    steps: 'Each listed account adds an authenticator or passkey under Account → Security before anything else.',
    verification: 'No privileged account is listed as without a second factor.',
    rollback: 'Nothing to roll back: adding a factor changes no other setting.',
    recheck: RECHECK, neverExcept: 'A privileged account without a second factor can do everything its role can with one stolen password. Add a factor.',
  },
  {
    id: 'access.privileged_accounts', scopes: ['installation', 'business'], area: 'access', severity: 'info',
    title: 'Privileged accounts',
    why: 'Who holds platform-wide or whole-business power. Platform Admins pass every permission check in every business.',
    steps: 'Review the list; remove a role from anyone who no longer needs it under Users.',
    verification: 'The counts match the people you expect.',
    rollback: 'A role removed by mistake is given back under Users.',
    recheck: RECHECK, neverExcept: null,
  },
  {
    id: 'access.standing_technician_grants', scopes: ['installation', 'business'], area: 'access', severity: 'low',
    title: 'Technician access expires',
    why: 'A technician assignment with no end date is standing access: it lasts until someone remembers to remove it.',
    steps: 'Give each listed assignment an end date, or replace it with a time-limited grant, under Settings → Technician access.',
    verification: 'No approved assignment without an end date is listed.',
    rollback: 'An end date can be removed or moved later under Settings → Technician access.',
    recheck: RECHECK, neverExcept: null,
  },
  {
    id: 'access.delegated_admin', scopes: ['installation', 'business'], area: 'access', severity: 'info',
    title: 'Business Users with administrative permissions',
    why: 'Managing users, security exceptions, scripts or patch approval is administrative power held outside the Business Owner role.',
    steps: 'Review the count under Users and remove a permission nobody uses.',
    verification: 'The count matches the people you expect.',
    rollback: 'A permission removed by mistake is given back under Users.',
    recheck: RECHECK, neverExcept: null,
  },
  {
    id: 'apikeys.hygiene', scopes: ['installation', 'business'], area: 'access', severity: 'low',
    title: 'API keys expire and are in use',
    why: 'A key that never expires, or that nobody has used for 90 days, is a credential nobody is watching.',
    steps: 'Revoke keys nobody uses and re-issue the rest with an expiry under Administration → API keys.',
    verification: 'No active key is listed as never expiring or unused for 90 days.',
    rollback: 'A revoked key cannot be restored; issue a new one and update the system that used it.',
    recheck: RECHECK, neverExcept: null,
  },
  {
    id: 'keys.encryption_at_rest', scopes: ['installation'], area: 'keys', severity: 'critical',
    title: 'The encryption key and signing secrets meet the rules',
    why: 'ENCRYPTION_KEY seals stored secrets (RustDesk passwords, provider keys); JWT_SECRET and LAUNCHER_TOKEN_SECRET sign sessions and launch links.',
    steps: 'Generate a separate value for each with `openssl rand -hex 32` in /etc/reboot-remote/api.env and restart the API. Changing ENCRYPTION_KEY needs the stored secrets re-sealed first (docs/server-security.md).',
    verification: 'The API starts (it refuses to start with a missing, repeated or shared secret) and this check passes.',
    rollback: 'Restore the previous api.env from your backup and restart the API.',
    recheck: 'Restart the API, then select Recheck.', neverExcept: 'The API depends on these to protect stored secrets and sessions. Fix the configuration.',
  },
  {
    id: 'keys.rotation_record', scopes: ['installation'], area: 'keys', severity: 'low',
    title: 'When secrets were last changed',
    why: 'Rem0te keeps no record of when ENCRYPTION_KEY, JWT_SECRET or LAUNCHER_TOKEN_SECRET were last changed, so it cannot say whether they are due.',
    steps: 'Keep the date of each change in your own records (a change ticket or the server\'s configuration management).',
    verification: 'Your records name a date for each secret.',
    rollback: 'Nothing to roll back.',
    recheck: RECHECK, neverExcept: null,
  },
  {
    id: 'keys.session_recording', scopes: ['installation'], area: 'keys', severity: 'medium',
    title: 'Session recordings are encrypted with their own key',
    why: 'Recordings are sealed with SESSION_RECORDING_KEY. Without a key and a directory, recordings are not kept at all.',
    steps: 'Set SESSION_RECORDING_KEY and SESSION_RECORDING_DIR together in /etc/reboot-remote/api.env (docs/session-recording.md).',
    verification: 'Both are set and the API starts.',
    rollback: 'Remove both to stop keeping recordings; existing recordings stay sealed under the key they were written with.',
    recheck: 'Restart the API, then select Recheck.', neverExcept: null,
  },
  {
    id: 'config.unsafe_switches', scopes: ['installation'], area: 'configuration', severity: 'critical',
    title: 'No test or diagnostic switch is on',
    why: 'NODE_ENV other than production, a background job switched off, or Managed Secure Access grants on before their agent side ships each removes a safeguard silently.',
    steps: 'Remove the listed settings from /etc/reboot-remote/api.env, set NODE_ENV=production and restart the API.',
    verification: 'This check passes and Security → Server security lists no process switch.',
    rollback: 'Put the previous api.env back and restart the API (test stacks only).',
    recheck: 'Restart the API, then select Recheck.', neverExcept: 'These switches exist for test stacks; in production each one silently stops a safeguard.',
  },
  {
    id: 'config.database_tls', scopes: ['installation'], area: 'configuration', severity: 'medium',
    title: 'The database connection is encrypted when it leaves this host',
    why: 'A database on another host reached without TLS carries every stored record in the clear across the network.',
    steps: 'Add sslmode=verify-full (or at least sslmode=require) to DATABASE_URL and restart the API.',
    verification: 'This check passes; a database on this host is not applicable.',
    rollback: 'Remove the sslmode parameter and restart the API.',
    recheck: 'Restart the API, then select Recheck.', neverExcept: null,
  },
  {
    id: 'software.installed_version', scopes: ['installation'], area: 'software', severity: 'info',
    title: 'Installed version',
    why: 'The version, Node.js runtime and last database migration this installation runs. Release notes and fixed versions are in CHANGELOG.md.',
    steps: 'Compare with the latest release under Settings → Updates and upgrade as docs/updates.md describes.',
    verification: 'The version shown is the one you deployed.',
    rollback: 'docs/updates.md describes rolling back a release.',
    recheck: RECHECK, neverExcept: null,
  },
  {
    id: 'backup.database', scopes: ['installation'], area: 'backup', severity: 'high',
    title: 'Rem0te\'s own database is backed up and a restore has been tested',
    why: 'Rem0te does not back up its own database and cannot observe a backup taken outside it, or whether a restore works.',
    steps: 'Back up the PostgreSQL database and /etc/reboot-remote off the host, test a restore on a scratch server, and record the date (docs/server-security.md, For operators).',
    verification: 'A restore on a scratch server signs in and lists your devices.',
    rollback: 'Nothing to roll back.',
    recheck: 'Rem0te cannot recheck this; record your own evidence and an exception with its expiry.', neverExcept: null,
  },
];

const BY_ID = new Map(IH_CHECKS.map((c) => [c.id, c]));
export function checkById(id: string): CheckDef | undefined { return BY_ID.get(id); }
export function checksFor(scope: IhScope): CheckDef[] { return IH_CHECKS.filter((c) => c.scopes.includes(scope)); }

// ── Masking ──────────────────────────────────────────────────────────────────

/** `alice@example.com` → `a***@e***.com`. Anything that is not an address is masked whole. */
export function maskEmail(email: string): string {
  const at = email.lastIndexOf('@');
  if (at < 1) return '***';
  const dom = email.slice(at + 1);
  const dot = dom.lastIndexOf('.');
  const tld = dot > 0 ? dom.slice(dot) : '';
  return `${email[0]}***@${dom[0] ?? ''}***${tld}`;
}

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const IPV4_RE = /\b(\d{1,3})\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;
const LONG_HEX_RE = /\b[0-9a-fA-F]{24,}\b/g;
const LONG_B64_RE = /\b[A-Za-z0-9+/_-]{32,}={0,2}/g;
const TLDS = new Set(['com', 'net', 'org', 'io', 'dev', 'app', 'cloud', 'uk', 'de', 'fr', 'nl', 'eu', 'us', 'ca', 'au', 'info', 'biz', 'co', 'me', 'tech', 'local', 'lan', 'internal', 'example', 'invalid', 'test']);
/** Masked values are at most this long: masking is linear in it. */
export const MASK_MAX = 2000;

/** A host name under a common top-level domain, decided by its labels (no nested pattern to backtrack). */
function isHostName(tok: string): boolean {
  const labels = tok.split('.');
  return labels.length >= 2 && labels.length <= 10 && TLDS.has(labels[labels.length - 1].toLowerCase())
    && labels.every((l) => l.length >= 1 && l.length <= 63 && /^[A-Za-z0-9-]+$/.test(l) && !l.startsWith('-') && !l.endsWith('-'));
}
/** An IPv6 address: three or more hex groups of at most four, with "::" or a hex letter (so 10:00:00 is a time). */
function isIpv6(tok: string): boolean {
  const parts = tok.split(':');
  const groups = parts.filter(Boolean);
  return parts.length >= 3 && groups.length >= 3 && groups.every((g) => g.length <= 4) && (tok.includes('::') || /[a-fA-F]/.test(tok));
}

/**
 * Mask what an observed value may carry: e-mail addresses, IPv4 and IPv6
 * addresses, host names under common top-level domains, and long hex or
 * base64 runs (keys, tokens, fingerprints). Applied to every observed value
 * and every host finding before it leaves the service.
 */
export function maskText(input: string): string {
  return input.slice(0, MASK_MAX)
    .replace(EMAIL_RE, (m) => maskEmail(m))
    .replace(LONG_HEX_RE, '[redacted]')
    .replace(LONG_B64_RE, (m) => (/[0-9]/.test(m) && /[A-Za-z]/.test(m) ? '[redacted]' : m))
    .replace(IPV4_RE, (_m, a: string) => `${a}.x.x.x`)
    .replace(/[0-9A-Fa-f:]+/g, (m) => (isIpv6(m) ? '[ipv6]' : m))
    .replace(/[A-Za-z0-9.-]+/g, (m) => {
      const t = m.replace(/^\.+|\.+$/g, '');
      if (!isHostName(t)) return m;
      return m.replace(t, `${t[0]}***${t.slice(t.lastIndexOf('.'))}`);
    });
}

// ── Facts and decisions ─────────────────────────────────────────────────────

export type Read<T> = { ok: true; v: T; at: string } | { ok: false; why: string; at: string };

export interface AccountFacts {
  active: number;
  withMfa: number;
  /** Masked e-mail addresses, at most 20. */
  withoutMfaSample: string[];
  privileged: Array<{ kind: 'platform_admin' | 'break_glass' | 'platform_permissions' | 'owner'; email: string; mfa: boolean }>;
  /** Business Users holding users:manage, security:configure, scripts:enable or patching:approve. */
  delegatedAdmins: number;
}
export interface GrantFacts { approved: number; standing: number; standingWholeBusiness: number; pending: number }
export interface KeyFacts { active: number; neverExpire: number; unused: number }
export interface EnvFacts {
  secretProblems: number;
  nodeEnv: string;
  offSwitches: string[];
  msaGrants: boolean;
  recordingKey: boolean;
  recordingDir: boolean;
  recordingPreviousKeys: number;
  /** loopback: the database is on this host (or a unix socket); tls: sslmode requires it; plain: neither; unknown: unparsable. */
  database: 'loopback' | 'tls' | 'plain' | 'unknown';
  sslmode: string | null;
}
export interface VersionFacts { version: string; codename: string | null; node: string; migration: string | null }
export interface Facts {
  scope: IhScope;
  accounts: Read<AccountFacts>;
  grants: Read<GrantFacts>;
  keys: Read<KeyFacts>;
  env?: Read<EnvFacts>;
  version?: Read<VersionFacts>;
}

export interface Observation { status: IhStatus; observed: string; checkedAt: string; affected: number | null }

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const unknownOf = (r: { why: string; at: string }): Observation => ({ status: 'unknown', observed: `Could not be read: ${r.why}`, checkedAt: r.at, affected: null });

/** One check's observation from the facts. A source that could not be read is unknown, never pass. */
export function observe(id: string, f: Facts): Observation {
  switch (id) {
    case 'identity.mfa_coverage': {
      const r = f.accounts; if (!r.ok) return unknownOf(r);
      const a = r.v; const without = a.active - a.withMfa;
      if (a.active === 0) return { status: 'not_applicable', observed: 'No active accounts.', checkedAt: r.at, affected: 0 };
      const pct = Math.round((a.withMfa / a.active) * 100);
      return { status: without ? 'fail' : 'pass', checkedAt: r.at, affected: without,
        observed: `${a.withMfa} of ${a.active} active accounts (${pct}%) have an authenticator or passkey.${without ? ` Without one: ${a.withoutMfaSample.join(', ')}${without > a.withoutMfaSample.length ? ` and ${without - a.withoutMfaSample.length} more` : ''}.` : ''}` };
    }
    case 'identity.privileged_mfa': {
      const r = f.accounts; if (!r.ok) return unknownOf(r);
      const weak = r.v.privileged.filter((p) => !p.mfa);
      if (r.v.privileged.length === 0) return { status: 'not_applicable', observed: 'No active privileged accounts.', checkedAt: r.at, affected: 0 };
      return { status: weak.length ? 'fail' : 'pass', checkedAt: r.at, affected: weak.length,
        observed: weak.length ? `Without a second factor: ${weak.slice(0, 20).map((p) => `${p.email} (${KIND_LABEL[p.kind]})`).join(', ')}.` : `${plural(r.v.privileged.length, 'privileged account')}, each with an authenticator or passkey.` };
    }
    case 'access.privileged_accounts': {
      const r = f.accounts; if (!r.ok) return unknownOf(r);
      const n = (k: AccountFacts['privileged'][number]['kind']) => r.v.privileged.filter((p) => p.kind === k).length;
      const parts = f.scope === 'installation'
        ? [plural(n('platform_admin'), 'Platform Admin'), plural(n('break_glass'), 'break-glass account'), plural(n('platform_permissions'), 'holder', 'holders') + ' of a platform permission', plural(n('owner'), 'Business Owner')]
        : [plural(n('owner'), 'Business Owner')];
      return { status: 'info', checkedAt: r.at, affected: r.v.privileged.length,
        observed: `${parts.join(', ')}.${f.scope === 'business' ? ' Platform Admins of this installation can also act in this business; they are listed only to a Platform Admin.' : ''}` };
    }
    case 'access.standing_technician_grants': {
      const r = f.grants; if (!r.ok) return unknownOf(r);
      const g = r.v;
      if (g.approved === 0 && g.pending === 0) return { status: 'not_applicable', observed: 'No technician assignments.', checkedAt: r.at, affected: 0 };
      return { status: g.standing ? 'fail' : 'pass', checkedAt: r.at, affected: g.standing,
        observed: `${plural(g.approved, 'approved assignment')}: ${g.standing} with no end date (${g.standingWholeBusiness} of them on every device of a business); ${g.pending} awaiting approval.` };
    }
    case 'access.delegated_admin': {
      const r = f.accounts; if (!r.ok) return unknownOf(r);
      return { status: 'info', checkedAt: r.at, affected: r.v.delegatedAdmins,
        observed: `${plural(r.v.delegatedAdmins, 'Business User')} ${r.v.delegatedAdmins === 1 ? 'holds' : 'hold'} users:manage, security:configure, scripts:enable or patching:approve.` };
    }
    case 'apikeys.hygiene': {
      const r = f.keys; if (!r.ok) return unknownOf(r);
      const k = r.v;
      if (k.active === 0) return { status: 'not_applicable', observed: 'No active API keys.', checkedAt: r.at, affected: 0 };
      const bad = k.neverExpire + k.unused;
      return { status: bad ? 'fail' : 'pass', checkedAt: r.at, affected: bad,
        observed: `${plural(k.active, 'active key')}: ${k.neverExpire} never expire, ${k.unused} unused for ${IH_STALE_KEY_DAYS} days or more.` };
    }
    case 'keys.encryption_at_rest': {
      const r = f.env; if (!r) return notInScope(f); if (!r.ok) return unknownOf(r);
      return { status: r.v.secretProblems ? 'fail' : 'pass', checkedAt: r.at, affected: r.v.secretProblems,
        observed: r.v.secretProblems ? `${plural(r.v.secretProblems, 'rule')} broken (names only in the API log at start; values are never shown).` : 'ENCRYPTION_KEY, JWT_SECRET and LAUNCHER_TOKEN_SECRET are set, distinct and meet the rules. Values are never shown.' };
    }
    case 'keys.rotation_record':
      return { status: 'unknown', checkedAt: f.env?.at ?? f.accounts.at, affected: null, observed: 'Not observable: Rem0te keeps no record of when its secrets were last changed.' };
    case 'keys.session_recording': {
      const r = f.env; if (!r) return notInScope(f); if (!r.ok) return unknownOf(r);
      const e = r.v;
      if (!e.recordingKey && !e.recordingDir) return { status: 'not_applicable', observed: 'Session recording is not configured, so no recording is kept.', checkedAt: r.at, affected: 0 };
      return { status: e.recordingKey && e.recordingDir ? 'pass' : 'fail', checkedAt: r.at, affected: null,
        observed: `SESSION_RECORDING_KEY ${e.recordingKey ? 'set' : 'unset'}, SESSION_RECORDING_DIR ${e.recordingDir ? 'set' : 'unset'}, ${plural(e.recordingPreviousKeys, 'previous key')}. Values are never shown.` };
    }
    case 'config.unsafe_switches': {
      const r = f.env; if (!r) return notInScope(f); if (!r.ok) return unknownOf(r);
      const e = r.v;
      const on = [...(e.nodeEnv === 'production' ? [] : [`NODE_ENV=${e.nodeEnv}`]), ...e.offSwitches.map((s) => `${s}=off`), ...(e.msaGrants ? ['MSA_GRANTS=on'] : [])];
      return { status: on.length ? 'fail' : 'pass', checkedAt: r.at, affected: on.length,
        observed: on.length ? `Set: ${on.join(', ')}.` : 'NODE_ENV=production; no background job switched off; MSA_GRANTS off.' };
    }
    case 'config.database_tls': {
      const r = f.env; if (!r) return notInScope(f); if (!r.ok) return unknownOf(r);
      const e = r.v;
      if (e.database === 'unknown') return { status: 'unknown', observed: 'DATABASE_URL could not be parsed.', checkedAt: r.at, affected: null };
      if (e.database === 'loopback') return { status: 'not_applicable', observed: 'The database is on this host (loopback address or local socket).', checkedAt: r.at, affected: 0 };
      return { status: e.database === 'tls' ? 'pass' : 'fail', checkedAt: r.at, affected: null,
        observed: `The database is on another host (name withheld); sslmode=${e.sslmode ?? '(unset)'}.` };
    }
    case 'software.installed_version': {
      const r = f.version; if (!r) return notInScope(f); if (!r.ok) return unknownOf(r);
      const v = r.v;
      return { status: 'info', checkedAt: r.at, affected: null,
        observed: `Rem0te ${v.version}${v.codename ? ` (${v.codename})` : ''}; Node.js ${v.node}; last database migration ${v.migration ?? 'unknown'}.` };
    }
    case 'backup.database':
      return { status: 'unknown', checkedAt: f.env?.at ?? f.accounts.at, affected: null, observed: 'Not observable: Rem0te does not back up its own database and cannot see a backup or restore test taken outside it.' };
    default:
      return { status: 'unknown', observed: 'No such check.', checkedAt: f.accounts.at, affected: null };
  }
}
const notInScope = (f: Facts): Observation => ({ status: 'not_applicable', observed: 'Not read at this scope.', checkedAt: f.accounts.at, affected: null });

const KIND_LABEL: Record<AccountFacts['privileged'][number]['kind'], string> = {
  platform_admin: 'Platform Admin', break_glass: 'break-glass', platform_permissions: 'platform permission', owner: 'Business Owner',
};

// ── Exceptions ──────────────────────────────────────────────────────────────

export interface ExceptionRow {
  id: string; checkId: string; customerId: string | null; reason: string;
  ownerLabel: string; expiresAt: Date; createdAt: Date; createdByLabel: string;
  endedAt: Date | null; endCause: string | null;
}
export interface HeldExceptionView { id: string; reason: string; owner: string; expiresAt: string; grantedAt: string; grantedBy: string }

/** Whether an exception holds now: not ended and not past its expiry. */
export function holds(e: Pick<ExceptionRow, 'endedAt' | 'expiresAt'>, now: number): boolean {
  return e.endedAt === null && e.expiresAt.getTime() > now;
}

/** Why an exception cannot be granted on this check in this state, or null when it can. */
export function refuseException(def: CheckDef | undefined, scope: IhScope, status: IhStatus | null): string | null {
  if (!def || !def.scopes.includes(scope)) return 'No such check at this scope.';
  if (def.neverExcept) return def.neverExcept;
  if (status !== 'fail' && status !== 'unknown') return 'Only a failing or unknown check can be excepted.';
  return null;
}

/** A reason, trimmed, 3–300 characters, no control characters; or null. */
export function cleanIhReason(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  // eslint-disable-next-line no-control-regex -- refusing control characters is the point
  if (t.length < IH_REASON_MIN || t.length > IH_REASON_MAX || /[\u0000-\u001f\u007f]/.test(t)) return null;
  return t;
}
/** Whole days 1–365; anything else is null. There is no default and no "never". */
export function expiryDays(v: unknown): number | null {
  return typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= IH_EXCEPTION_MAX_DAYS ? v : null;
}

// ── The view ────────────────────────────────────────────────────────────────

export interface CheckResult extends Observation {
  id: string; area: IhArea; title: string; severity: IhSeverity;
  why: string; steps: string; verification: string; rollback: string; recheck: string;
  exceptable: boolean; exception: HeldExceptionView | null;
}
export interface Summary { pass: number; fail: number; unknown: number; not_applicable: number; info: number; excepted: number; failing: Record<IhSeverity, number> }

/** Every check at the scope, masked, with any exception that holds. */
export function evaluate(f: Facts, held: Map<string, HeldExceptionView>): CheckResult[] {
  return checksFor(f.scope).map((d) => {
    const o = observe(d.id, f);
    const ex = (o.status === 'fail' || o.status === 'unknown') && !d.neverExcept ? held.get(d.id) ?? null : null;
    return {
      id: d.id, area: d.area, title: d.title, severity: d.severity,
      status: o.status, observed: maskText(o.observed), checkedAt: o.checkedAt, affected: o.affected,
      why: d.why, steps: d.steps, verification: d.verification, rollback: d.rollback, recheck: d.recheck,
      exceptable: d.neverExcept === null, exception: ex,
    };
  });
}

/** Counts. An excepted check is counted as excepted and never as pass; its status is unchanged underneath. */
export function summarize(rs: ReadonlyArray<Pick<CheckResult, 'status' | 'severity' | 'exception'>>): Summary {
  const s: Summary = { pass: 0, fail: 0, unknown: 0, not_applicable: 0, info: 0, excepted: 0, failing: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
  for (const r of rs) {
    if (r.exception) { s.excepted++; continue; }
    s[r.status]++;
    if (r.status === 'fail') s.failing[r.severity]++;
  }
  return s;
}

/**
 * The database's place from DATABASE_URL, never the URL itself: on this host
 * (loopback or a socket), with TLS required, plain, or unparsable.
 */
export function databaseOf(url: string | undefined): { database: EnvFacts['database']; sslmode: string | null } {
  if (!url) return { database: 'unknown', sslmode: null };
  // A unix socket (`postgresql://user@/db?host=/var/run/postgresql`) is not a URL the parser accepts.
  if (/[?&]host=(\/|%2F)/i.test(url)) return { database: 'loopback', sslmode: /[?&]sslmode=([a-z-]+)/.exec(url)?.[1] ?? null };
  let u: URL;
  try { u = new URL(url); } catch { return { database: 'unknown', sslmode: null }; }
  const sslmode = u.searchParams.get('sslmode');
  const host = (u.searchParams.get('host') ?? u.hostname).replace(/^\[|\]$/g, '').toLowerCase();
  if (!host || host.startsWith('/') || host === 'localhost' || host === '::1' || /^127\./.test(host)) return { database: 'loopback', sslmode };
  return { database: sslmode && ['require', 'verify-ca', 'verify-full'].includes(sslmode) ? 'tls' : 'plain', sslmode };
}

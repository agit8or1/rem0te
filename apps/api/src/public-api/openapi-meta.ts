import { z } from 'zod';
import { COMPLIANCE_PAGE, SECURITY_PAGE } from './security-query';

/**
 * What the public API's OpenAPI document says about each handler that the
 * decorators cannot (0.121). Pure: zod only, no clock, no I/O.
 *
 * The routes, methods, status codes, scopes, rate limits and request bodies
 * come from the compiled controller's own metadata and the DTO classes
 * (scripts/gen-public-openapi.mjs). This file adds only the summary, the
 * query parameters of a handler that takes a bare `@Query()`, the response
 * shape and the errors a service raises. The generator refuses a handler
 * with no entry here, and an entry with no handler.
 *
 * Response shapes are the documented fields, not every column: objects are
 * open (`additionalProperties`), so a field added later is not a break.
 */

/** `GET /pub/v1/computers` paging. The controller reads these. */
export const COMPUTERS_PAGE = { defaultLimit: 50, maxLimit: 200 } as const;

const id = z.string().describe('Record id (cuid)');
const iso = z.string().describe('ISO 8601 date-time');
const ok = <T extends z.ZodType>(data: T) => z.looseObject({ success: z.literal(true), data });

const Business = z.looseObject({
  id, name: z.string(), code: z.string().nullable().optional(), email: z.string().nullable().optional(),
  city: z.string().nullable().optional(), state: z.string().nullable().optional(), country: z.string().nullable().optional(),
  isActive: z.boolean(), quickConnectEnabled: z.boolean().optional(), createdAt: iso,
  _count: z.looseObject({ endpoints: z.number().int(), sites: z.number().int() }).optional(),
});

const Membership = z.looseObject({
  id, userId: id, customerId: id, isActive: z.boolean(),
  capabilities: z.array(z.string()).describe('Empty means the role defaults apply'),
  role: z.looseObject({ name: z.string() }),
  user: z.looseObject({
    id, email: z.string(), firstName: z.string().nullable(), lastName: z.string().nullable(),
    jobTitle: z.string().nullable().optional(), status: z.string(),
  }),
});

const Computer = z.looseObject({
  id, name: z.string(), hostname: z.string().nullable(),
  status: z.string().describe('Administrative state: ACTIVE, ARCHIVED, PENDING_ENROLLMENT'),
  platform: z.string().nullable(), osVersion: z.string().nullable().optional(),
  isOnline: z.boolean().describe('Reachable: a recent heartbeat or a live RustDesk registration'),
  connectivity: z.enum(['online', 'agent_silent', 'offline']).optional(),
  lastSeenAt: iso.nullable(), customerId: id,
  rustdeskNode: z.looseObject({
    rustdeskId: z.string().nullable(), lastSeenAt: iso.nullable(),
    hasPassword: z.boolean().describe('The password itself is never returned'),
  }).nullable().optional(),
});

const EnrollmentToken = z.looseObject({ id, expiresAt: iso });

// ── Security (0.130, in.security-api, §122) ────────────────────────────────
// Every security route pages the same way and answers in the same envelope.
const Page = <T extends z.ZodType>(item: T, extra: Record<string, z.ZodType> = {}) => ok(z.looseObject({
  items: z.array(item),
  nextCursor: z.string().nullable().describe('Pass as `cursor` for the next page; null on the last page'),
  limit: z.number().int(),
  asOf: iso.describe('When this page was read. Use the first page\'s `asOf` as the next sync\'s `updatedSince`'),
  ...extra,
}));
const pageQuery = (bounds: { defaultLimit: number; maxLimit: number }) => ({
  cursor: { schema: z.string().max(512), description: 'The `nextCursor` of the previous page. Opaque; refused (400 BAD_CURSOR) on another route or with other filters' },
  limit: {
    schema: z.number().int().min(1).max(bounds.maxLimit).default(bounds.defaultLimit),
    description: `Page size; above ${bounds.maxLimit} is capped at ${bounds.maxLimit}`,
  },
});
const sinceQuery = (what: string) => ({
  updatedSince: { schema: z.string(), description: `Only records ${what} at or after this time. Strict ISO 8601 with Z or an offset, e.g. 2026-12-01T00:00:00Z` },
});
const deviceQuery = { deviceId: { schema: z.string(), description: 'One device. Outside the key\'s business: 404' } };
const DeviceRef = z.looseObject({ id, name: z.string() });
const securityErrors = {
  400: 'A parameter the route does not take (UNKNOWN_PARAMETER), a malformed value (BAD_FILTER, BAD_ID, BAD_LIMIT, BAD_UPDATED_SINCE, BAD_PARAMETER), or a cursor from another route or other filters (BAD_CURSOR)',
  404: 'A device id that is not in the key\'s business',
} as const;
const FINDING_STATUS = z.enum(['pass', 'fail', 'unknown', 'not_applicable']);
const FINDING_FILTER = z.enum(['fail', 'pass', 'unknown', 'not_applicable', 'stale', 'excepted']);
const Finding = z.looseObject({
  id, device: DeviceRef, customerId: id, siteId: id.nullable(),
  controlId: z.string(), title: z.string(), category: z.string(), severity: z.string(), critical: z.boolean(),
  status: FINDING_STATUS.describe('As read now: a finding past its freshness limit is unknown, never what it said'),
  storedStatus: FINDING_STATUS.describe('What the device last reported'),
  unknown: z.boolean(), stale: z.boolean().describe('Past its control\'s freshness limit'), staleAt: iso.nullable(),
  excepted: z.boolean().describe('A current failure an exception holds on. Still a failure: never passing'),
  exception: z.looseObject({ id: z.string(), scopeKind: z.enum(['endpoint', 'group', 'customer']), expiresAt: iso }).nullable(),
  passing: z.boolean().describe('True only for a fresh pass. Unknown, stale, not applicable and excepted are never passing'),
  evidence: z.string().describe('One line, as the Center shows it. The basis and fingerprint are never returned'),
  managedBy: z.string().nullable(), checkedAt: iso, statusSince: iso,
  updatedAt: iso.describe('When Rem0te last assessed it: what updatedSince compares'),
});
const findingQuery = {
  ...pageQuery(SECURITY_PAGE),
  updatedSince: { schema: z.string(), description: 'Only findings assessed at or after this time. Strict ISO 8601 with Z or an offset' },
  status: { schema: FINDING_FILTER, description: 'One status as read now (pass, fail, unknown and not_applicable are fresh only), or stale, or excepted' },
  severity: { schema: z.enum(['low', 'medium', 'high', 'critical']), description: 'One severity' },
  category: { schema: z.string(), description: 'One category of the control catalog' },
  controlId: { schema: z.string(), description: 'One control id of the catalog' },
};
const ScoreState = z.enum(['scored', 'not_enough_evidence', 'no_snapshot', 'not_applicable']);
const DeviceScore = z.looseObject({
  state: ScoreState, score: z.number().int().nullable().describe('Only when scored; never a number below 50% coverage'),
  band: z.string().nullable(), coverage: z.number().nullable(), confidence: z.string().nullable(), excepted: z.number().int(),
  stale: z.boolean().describe('No snapshot from today or yesterday (UTC)'), enoughEvidence: z.boolean(),
});
const RollupView = z.looseObject({
  devices: z.number().int(), scored: z.number().int(), notEnoughEvidence: z.number().int(), noSnapshot: z.number().int(), notApplicable: z.number().int(),
  excepted: z.number().int(), score: z.number().int().nullable().describe('The mean of the devices with a number; null under 50% coverage'),
  band: z.string().nullable(), label: z.string(), coverage: z.number().nullable(), oldestAt: iso.nullable(), confidence: z.string(),
});
const Kev = z.looseObject({ dateAdded: z.string(), dueDate: z.string().nullable(), ransomware: z.boolean() }).nullable().describe('Only when the KEV feed is on');
const Epss = z.looseObject({ score: z.number(), percentile: z.number(), scoreDate: z.string().nullable() }).nullable().describe('Only when the EPSS feed is on');
const Cvss = z.looseObject({ score: z.number(), version: z.string(), severity: z.string() }).nullable().describe('Only when the NVD feed is on (0.143)');
const Feeds = z.array(z.looseObject({ feed: z.enum(['kev', 'epss', 'nvd', 'msrc', 'apps']), enabled: z.boolean(), state: z.string(), lastSuccessAt: iso.nullable(), ageHours: z.number().nullable() }));

export interface OperationMeta {
  summary: string;
  description?: string;
  /** Query parameters for a handler that takes a bare `@Query()` object. */
  query?: Record<string, { schema: z.ZodType; description: string }>;
  response: z.ZodType;
  /** Errors a service raises beyond what the generator derives (401, 429, 400 on a body, 404 on an id). */
  errors?: Partial<Record<'400' | '403' | '404' | '409', string>>;
}

export const OPERATIONS: Record<string, OperationMeta> = {
  whoami: {
    summary: 'The key\'s business, id and scopes',
    description: 'The cheapest call for checking a key works. Fields are at the top level; there is no `data`. The one route that needs no scope (0.161: the reviewed identity-only route, `x-identity-only`). `kind` is always `apikey`: the caller is the key, never the person who created it.',
    response: z.looseObject({
      success: z.literal(true), kind: z.literal('apikey'), businessId: id, apiKeyId: id, scopes: z.array(z.string()), timestamp: iso,
    }),
  },
  listBusinesses: {
    summary: 'The key\'s own business',
    description: 'Always exactly one element. `search` narrows by name.',
    response: ok(z.array(Business)),
  },
  getBusiness: {
    summary: 'One business',
    description: 'Another business\'s id is a 404.',
    response: ok(Business),
    errors: { 404: 'Not the key\'s business, or no such business' },
  },
  createBusiness: {
    summary: 'Create a business (always refused)',
    description: 'Creating a business is a Platform Admin\'s, and an API key never is one. Kept so the route answers 403, not 404.',
    response: ok(Business),
    errors: { 403: 'Always, `MACHINE_CREDENTIAL_REFUSED` (0.161): an API key is never a Platform Admin' },
  },
  listUsers: {
    summary: 'The people in the key\'s business',
    response: ok(z.array(Membership)),
  },
  inviteUser: {
    summary: 'Add a Business User (invited by email)',
    description: '0.161: a key adds Business Users only, with the Business User defaults (`computers:view`, `computers:connect`) or fewer. The invitation is emailed to the person; no invite token is returned. Outbound email must be on.',
    response: ok(z.looseObject({
      membership: z.looseObject({ id }),
      invitation: z.looseObject({ delivery: z.literal('email'), sent: z.boolean(), status: z.string() }),
    })),
    errors: {
      400: 'Validation; `API_KEY_OWNER_REFUSED` (`level: BUSINESS_OWNER`); `API_KEY_CAPABILITIES_REFUSED` (anything beyond the Business User defaults)',
      409: '`EMAIL_NOT_CONFIGURED` (outbound email is off); `ACCOUNT_EXISTS` (the email already has an account); or the email already belongs to a member',
    },
  },
  listComputers: {
    summary: 'The business\'s devices, a page at a time',
    description: 'Paged by number: page through until `page >= pages`. The security routes page by cursor instead.',
    query: {
      search: { schema: z.string(), description: 'Free-text search' },
      status: { schema: z.string(), description: 'Administrative state, e.g. ACTIVE' },
      platform: { schema: z.string(), description: 'windows, linux or macos' },
      page: { schema: z.number().int().min(1).default(1), description: 'Page number, from 1' },
      limit: {
        schema: z.number().int().min(1).max(COMPUTERS_PAGE.maxLimit).default(COMPUTERS_PAGE.defaultLimit),
        description: `Page size; above ${COMPUTERS_PAGE.maxLimit} is capped at ${COMPUTERS_PAGE.maxLimit}`,
      },
    },
    response: ok(z.looseObject({
      endpoints: z.array(Computer), total: z.number().int(), page: z.number().int(),
      limit: z.number().int(), pages: z.number().int(),
    })),
  },
  getComputer: {
    summary: 'One device',
    description: 'Another business\'s id is a 404.',
    response: ok(Computer),
    errors: { 404: 'Not the key\'s business, or no such device' },
  },
  mintEnrollment: {
    summary: 'Mint a one-time install command',
    description: 'The token is bound to the key\'s own business and returned once. Linux and macOS (0.212): `install.verifiedCommand` is the command that checks the signed release; prefer it to `command` whenever `commandVerified` is false and it is not null.',
    response: ok(z.looseObject({
      id, token: z.string().describe('Raw, shown once'), expiresAt: iso,
      install: z.looseObject({
        platform: z.enum(['windows', 'linux', 'macos']), url: z.string(),
        command: z.string().describe('The command to run. In signed_only with the verified Linux or macOS install published, this is the verified command'),
        commandVerified: z.boolean().describe('0.212: true when `command` is the verified Linux or macOS command (it checks the signed release before running anything)'),
        verifiedCommand: z.string().nullable().describe('0.212: the Linux or macOS command that downloads the signed bootstrap, checks its SHA-256 and the pinned root of trust, and runs only a signed installer. Null for Windows, or when this server publishes no verified install'),
      }),
    })),
    errors: {
      400: 'Validation, or an assigned user who is not an active member of the business',
      403: '`businessId` names another business',
    },
  },
  listEnrollment: {
    summary: 'Enrollment tokens of the key\'s business',
    response: ok(z.array(EnrollmentToken)),
  },
  securityFindings: {
    summary: 'Security findings across the key\'s devices',
    description: 'Ordered by finding id. Unknown, stale and excepted are fields of their own; `passing` is true only for a fresh pass. `status=stale` and `status=excepted` select those; `status=fail` includes excepted failures, which are still failures.',
    query: { ...findingQuery, ...deviceQuery },
    response: Page(Finding, { statement: z.string() }),
    errors: securityErrors,
  },
  securityDeviceFindings: {
    summary: 'One device\'s security findings',
    description: 'The same as `GET /security/findings` for one device. A device outside the key\'s business is a 404.',
    query: findingQuery,
    response: Page(Finding, { statement: z.string() }),
    errors: securityErrors,
  },
  securityScores: {
    summary: 'Each device\'s latest Security Posture and Endpoint Health scores',
    description: 'Ordered by device id. A device without a snapshot from today or yesterday (UTC) is `no_snapshot` and stale, never a number; under 50% coverage is `not_enough_evidence`, never a low number.',
    query: { ...pageQuery(SECURITY_PAGE), ...sinceQuery('with a daily score computed'), ...deviceQuery },
    response: Page(z.looseObject({
      device: DeviceRef, customerId: id, siteId: id.nullable(), platform: z.string().nullable(),
      posture: DeviceScore, health: DeviceScore, snapshotDay: z.string().nullable(), computedAt: iso.nullable(),
    }), { scoresVersion: z.number().int() }),
    errors: securityErrors,
  },
  securityScoreHistory: {
    summary: 'One device\'s daily score history',
    description: 'The stored daily rows, newest day first. History is never recomputed. A device outside the key\'s business is a 404.',
    query: { ...pageQuery(SECURITY_PAGE), ...sinceQuery('computed') },
    response: Page(z.looseObject({
      day: z.string().describe('UTC day, YYYY-MM-DD'), scoresVersion: z.number().int(),
      posture: z.looseObject({ state: ScoreState, score: z.number().int().nullable(), band: z.string().nullable(), coverage: z.number().nullable(), confidence: z.string(), excepted: z.number().int(), enoughEvidence: z.boolean() }),
      health: z.looseObject({ state: ScoreState, score: z.number().int().nullable(), band: z.string().nullable(), coverage: z.number().nullable(), confidence: z.string(), enoughEvidence: z.boolean() }),
      computedAt: iso,
    })),
    errors: securityErrors,
  },
  securityCustomers: {
    summary: 'Roll-ups of both scores per customer',
    description: 'For an API key, its own business: one row. A device with no number never moves a mean; no figure under 50% coverage.',
    query: pageQuery(SECURITY_PAGE),
    response: Page(z.looseObject({ customer: z.looseObject({ id, name: z.string() }), devices: z.number().int(), posture: RollupView, health: RollupView }), { statement: z.string() }),
    errors: { 400: securityErrors[400] },
  },
  securityExceptions: {
    summary: 'Security finding exceptions, read only',
    description: 'Ordered by id. Never the reason (`hasReason` only), the fingerprint, or who granted or ended one. An exception is never a pass. `updatedSince` matches one granted, ended or expired since.',
    query: {
      ...pageQuery(SECURITY_PAGE), ...sinceQuery('granted, ended or expired'),
      state: { schema: z.enum(['active', 'ended', 'all']).default('all'), description: 'Active, ended (including expired), or all' },
      controlId: { schema: z.string(), description: 'One control id of the catalog' },
      ...deviceQuery,
    },
    response: Page(z.looseObject({
      id: z.string(), controlId: z.string(), title: z.string(), scopeKind: z.enum(['endpoint', 'group', 'customer']),
      deviceId: id.nullable(), groupId: id.nullable(), customerId: id, state: z.enum(['active', 'expired', 'ended']),
      expiresAt: iso, createdAt: iso, endedAt: iso.nullable(), endReason: z.string().nullable(), hasReason: z.literal(true), passing: z.literal(false),
    })),
    errors: securityErrors,
  },
  securityVulnerabilities: {
    summary: 'CVEs the key\'s devices are exposed to, per CVE',
    description: 'Ordered by CVE id. `exposed` counts devices whose fresh scan names it; `unconfirmed` devices whose stale scan did, never counted as exposed or as not. KEV, EPSS and CVSS (from the NVD, 0.143) appear only when that feed is on.',
    query: { ...pageQuery(SECURITY_PAGE), kev: { schema: z.literal('only'), description: 'Only CVEs in the CISA KEV catalogue (needs the KEV feed on)' } },
    response: Page(z.looseObject({
      cve: z.string(), exposed: z.number().int(), unconfirmed: z.number().int(), kbs: z.array(z.string()), kev: Kev, epss: Epss, cvss: Cvss,
    }), { version: z.number().int(), summary: z.looseObject({}), feeds: Feeds, statement: z.string() }),
    errors: { 400: securityErrors[400] },
  },
  securityVulnerableDevices: {
    summary: 'Each device\'s vulnerability exposure',
    description: 'Ordered by device id. `unknown` (no scan, a stale scan, an agent too old) is its own state, never "none reported"; a stale scan\'s CVEs are `unconfirmedCves`, never exposure.',
    query: {
      ...pageQuery(SECURITY_PAGE), ...sinceQuery('scanned by Windows Update'),
      state: { schema: z.enum(['exposed', 'none_reported', 'unknown', 'not_applicable']), description: 'One exposure state' },
      ...deviceQuery,
    },
    response: Page(z.looseObject({
      device: DeviceRef, customerId: id, siteId: id.nullable(), platform: z.string().nullable(),
      state: z.enum(['exposed', 'none_reported', 'unknown', 'not_applicable']), reason: z.string().nullable(), unknown: z.boolean(),
      scannedAt: iso.nullable(), pendingUpdates: z.number().int(),
      cves: z.array(z.looseObject({ cve: z.string(), kev: z.boolean(), epss: z.number().nullable(), kbs: z.array(z.string()) })),
      unconfirmedCves: z.array(z.string()),
    }), { statement: z.string() }),
    errors: securityErrors,
  },
  securityPolicies: {
    summary: 'Security policies, read only',
    description: 'The key\'s business\'s policies and the global ones, ordered by id, with the current revision\'s settings and the assignments in the key\'s business. Audit mode only. Never a revision\'s reason or who made it.',
    query: { ...pageQuery(SECURITY_PAGE), ...sinceQuery('created, revised, assigned or unassigned') },
    response: Page(z.looseObject({
      id: z.string(), name: z.string(), mode: z.literal('audit'), global: z.boolean(), customerId: id.nullable(),
      revision: z.number().int(), digest: z.string().nullable(),
      settings: z.array(z.looseObject({ controlId: z.string(), value: z.enum(['required', 'not_required']) })),
      assignments: z.array(z.looseObject({ id: z.string(), scopeKind: z.string(), exclude: z.boolean(), deviceId: id.nullable(), createdAt: iso, endedAt: iso.nullable(), active: z.boolean() })),
      createdAt: iso, updatedAt: iso,
    })),
    errors: { 400: securityErrors[400] },
  },
  securityCompliance: {
    summary: 'Each device\'s effective security policy and compliance',
    description: 'Ordered by device id, decided on read. Audit mode: nothing is enforced. Compliant only from a current pass; unknown, stale and excepted are their own states, and a conflict is never resolved.',
    query: { ...pageQuery(COMPLIANCE_PAGE), ...deviceQuery },
    response: Page(z.looseObject({
      device: DeviceRef, customerId: id, siteId: id.nullable(), os: z.string().nullable(), mode: z.literal('audit'),
      state: z.enum(['conflict', 'not_compliant', 'unknown', 'excepted', 'compliant', 'no_requirement']),
      policies: z.array(z.looseObject({ id: z.string(), name: z.string(), revision: z.number().int(), state: z.string() })),
      settings: z.array(z.looseObject({ controlId: z.string(), value: z.string().nullable(), setting: z.string(), compliance: z.enum(['compliant', 'not_compliant', 'unknown', 'excepted', 'not_applicable', 'not_required', 'conflict']) })),
      excluded: z.array(z.looseObject({ policyId: z.string(), assignmentId: z.string(), scopeKind: z.string() })),
      otherPlatform: z.number().int(),
    })),
    errors: securityErrors,
  },
  // ── Security requests (0.149, §141): the two security routes that are not reads ──
  securityReassess: {
    summary: 'Ask one device to re-run its security checks now',
    description: 'Queues the read-only security checks the device already runs once a day (Defender, firewall, BitLocker, Secure Boot and TPM, local administrators, the security baseline) for its next check-in. Nothing else changes on the device, nothing already pending is asked again, and nothing is approved or signed: the findings arrive through the ordinary path and the read routes show them. Windows devices only. Audited. Its own budget: 6 a minute per key.',
    response: ok(z.looseObject({
      deviceId: id,
      queued: z.array(z.string()).describe('Security checks asked for now'),
      alreadyPending: z.array(z.string()).describe('Already waiting for the device: not asked again'),
      notAvailable: z.array(z.string()).describe('Checks the device\'s agent is too old for'),
      deduplicated: z.boolean().describe('True when nothing new was asked'),
      expiresAt: iso.nullable().describe('Queued checks the device has not picked up by then expire'),
    })),
    errors: {
      403: 'A containment pause on integrations for the business (CONTAINED)',
      404: 'A device id that is not in the key\'s business',
      409: 'Not a Windows device (REASSESS_NOT_SUPPORTED), a device that never authenticated (AGENT_NOT_BOUND), or an agent too old for every check (DIAGNOSTIC_NEEDS_NEWER_AGENT)',
    },
  },
  securityRemediationRequest: {
    summary: 'Request a fix for one failing finding',
    description: 'Records the request for a person with security:configure to see on the device. A PSA requests; Rem0te decides: nothing is fixed, approved, signed or run by this call, and a person acts on it, if at all, through the existing flows. One open request per device and control: asking again returns the open one (`deduplicated: true`). Only a current failing finding. The note is never echoed back or audited. Its own budget: 30 a minute per key.',
    response: ok(z.looseObject({
      request: z.looseObject({
        id: z.string(), findingId: id, deviceId: id, controlId: z.string(), externalRef: z.string().nullable(),
        hasNote: z.boolean().describe('The note itself is never returned'), state: z.enum(['open', 'dismissed', 'resolved']), requestedAt: iso,
        closedAt: iso.nullable(), resolvedEvidenceAt: iso.nullable(),
      }),
      deduplicated: z.boolean(),
    })),
    errors: {
      400: 'Validation, or a reference or note outside the rules (BAD_EXTERNAL_REF, BAD_NOTE)',
      403: 'A containment pause on integrations for the business (CONTAINED)',
      404: 'A finding id that is not in the key\'s business',
      409: 'The finding is not a current failure (FINDING_NOT_FAILING), or its control left the catalog (CONTROL_UNKNOWN)',
    },
  },
  // 0.153 (sec.remediation-request-act, §145): what became of a request.
  securityRemediationRequestRead: {
    summary: 'Read one fix request back, with what became of it',
    description: 'The request\'s state: `open`; `dismissed` by a person in Rem0te; or `resolved` by Rem0te itself when the finding next read a fresh pass taken after the request (`resolvedEvidenceAt` is when that pass was read). `closedAt` is when it left `open`. Never the note, and never who dismissed it. Only a request on a device of the key\'s business. A read: it changes nothing and is not audited.',
    response: ok(z.looseObject({
      id: z.string(), findingId: id, deviceId: id, controlId: z.string(), externalRef: z.string().nullable(),
      hasNote: z.boolean().describe('The note itself is never returned'), state: z.enum(['open', 'dismissed', 'resolved']), requestedAt: iso,
      closedAt: iso.nullable().describe('When it was dismissed or resolved; null while open'),
      resolvedEvidenceAt: iso.nullable().describe('When the passing reading that resolved it was taken'),
    })),
    errors: {
      404: 'A request id that is not on a device of the key\'s business',
    },
  },
};

import { z } from 'zod';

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
    description: 'The cheapest call for checking a key works. Fields are at the top level; there is no `data`.',
    response: z.looseObject({
      success: z.literal(true), businessId: id, apiKeyId: id, scopes: z.array(z.string()), timestamp: iso,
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
    errors: { 403: 'Always: an API key is never a Platform Admin' },
  },
  listUsers: {
    summary: 'The people in the key\'s business',
    response: ok(z.array(Membership)),
  },
  inviteUser: {
    summary: 'Add a Business User',
    description: '`BUSINESS_OWNER` needs a Platform Admin, so a key can add only Business Users.',
    response: ok(z.looseObject({})),
    errors: {
      400: 'Validation, or `level: BUSINESS_OWNER` (only a Platform Admin can create one)',
      409: 'The email already belongs to a member of this or another business',
    },
  },
  listComputers: {
    summary: 'The business\'s devices, a page at a time',
    description: 'The only paginated route: page through until `page >= pages`.',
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
    description: 'The token is bound to the key\'s own business and returned once.',
    response: ok(z.looseObject({
      id, token: z.string().describe('Raw, shown once'), expiresAt: iso,
      install: z.looseObject({ platform: z.enum(['windows', 'linux', 'macos']), url: z.string(), command: z.string() }),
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
};

import { BadRequestException } from '@nestjs/common';
import { COMPUTERS_PAGE } from './openapi-meta';
import { ID_RE, parseLimit, parseSince, SecurityQueryProblem } from './security-query';

/**
 * 0.285 (§292, P30): `GET /pub/v1/computers` paged by id. Returns null when
 * the request uses neither `cursor` nor `updated_since` (the old `page`
 * paging), else the parsed cursor (null to start: `cursor=` empty), the
 * `updated_since` time and the limit. `page` with either is refused: the two
 * pagings do not mix.
 */
export function parseComputersCursor(q: Record<string, unknown>): { cursor: string | null; updatedSince: Date | null; limit: number } | null {
  if (q.cursor === undefined && q.updated_since === undefined) return null;
  const bad = (code: string, message: string) => new BadRequestException({ code, message });
  if (q.page !== undefined) throw bad('BAD_PARAMETER', 'page and cursor (or updated_since) are two different pagings: use one.');
  if (q.cursor !== undefined && (typeof q.cursor !== 'string' || (q.cursor !== '' && !ID_RE.test(q.cursor)))) {
    throw bad('BAD_CURSOR', 'cursor is the nextCursor of the previous page, or empty to start.');
  }
  let since: number | null;
  try { since = parseSince(q.updated_since); } catch (e) {
    if (e instanceof SecurityQueryProblem) throw bad('BAD_UPDATED_SINCE', 'updated_since must be an ISO 8601 date-time with a zone, e.g. 2026-12-01T00:00:00Z.');
    throw e;
  }
  let limit: number;
  try { limit = parseLimit(q.limit, COMPUTERS_PAGE); } catch (e) {
    if (e instanceof SecurityQueryProblem) throw bad(e.code, e.message);
    throw e;
  }
  return { cursor: typeof q.cursor === 'string' && q.cursor ? q.cursor : null, updatedSince: since === null ? null : new Date(since), limit };
}

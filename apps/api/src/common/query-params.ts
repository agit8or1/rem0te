import { BadRequestException } from '@nestjs/common';

/**
 * Strict query-string values for list routes (0.325.3, §350). A query value
 * arrives as a string, an array (a repeated key) or not at all. These accept
 * exactly the shape the route documents and refuse anything else with a 400
 * that names the parameter, instead of passing NaN, a negative offset, an
 * Invalid Date or an unknown enum value on to the database, where it used to
 * surface as a 500, or quietly changing what was asked for.
 *
 * A limit above the route's documented page size is still brought down to
 * that size (the long-standing, documented cap); a limit below 1, a page below
 * 1 and anything that is not a whole number are refused.
 */

const INT = /^[0-9]{1,9}$/;

function bad(name: string, message: string): never {
  throw new BadRequestException({ code: 'BAD_QUERY', message: `${name} ${message}`, param: name });
}

/** One string, or undefined when the parameter is absent or empty. A repeated key is refused. */
function one(v: unknown, name: string): string | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  if (typeof v !== 'string') bad(name, 'must be given once, as text.');
  return v;
}

/** A page number: absent → 1; otherwise a whole number from 1 to 1,000,000. */
export function queryPage(v: unknown, name = 'page'): number {
  const s = one(v, name);
  if (s === undefined) return 1;
  if (!INT.test(s)) bad(name, 'must be a whole number of 1 or more.');
  const n = Number(s);
  if (n < 1 || n > 1_000_000) bad(name, 'must be from 1 to 1000000.');
  return n;
}

/** A page size: absent → def; otherwise a whole number of 1 or more, brought down to max. */
export function queryLimit(v: unknown, def: number, max: number, name = 'limit'): number {
  const s = one(v, name);
  if (s === undefined) return def;
  if (!INT.test(s)) bad(name, 'must be a whole number of 1 or more.');
  const n = Number(s);
  if (n < 1) bad(name, 'must be 1 or more.');
  return Math.min(n, max);
}

/** A bounded whole number: absent → def; otherwise from min to max, or refused. */
export function queryInt(v: unknown, def: number, min: number, max: number, name: string): number {
  const s = one(v, name);
  if (s === undefined) return def;
  if (!INT.test(s)) bad(name, `must be a whole number from ${min} to ${max}.`);
  const n = Number(s);
  if (n < min || n > max) bad(name, `must be a whole number from ${min} to ${max}.`);
  return n;
}

/** An ISO-8601 date or date-time: absent → undefined; otherwise a valid date, or refused. */
export function queryDate(v: unknown, name: string): Date | undefined {
  const s = one(v, name);
  if (s === undefined) return undefined;
  if (s.length > 40 || !/^\d{4}-\d{2}-\d{2}([T ][0-9:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(s)) bad(name, 'must be an ISO-8601 date or date-time.');
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) bad(name, 'must be a valid date.');
  return d;
}

/** One of a closed set of values: absent → undefined; otherwise a member, or refused. */
export function queryEnum<T extends string>(v: unknown, values: readonly T[], name: string): T | undefined {
  const s = one(v, name);
  if (s === undefined) return undefined;
  if (!(values as readonly string[]).includes(s)) bad(name, `must be one of: ${values.join(', ')}.`);
  return s as T;
}

/** One value of text up to max characters: absent → undefined; a repeated key or longer text is refused. */
export function queryText(v: unknown, max: number, name: string): string | undefined {
  const s = one(v, name);
  if (s === undefined) return undefined;
  if (s.length > max) bad(name, `must be at most ${max} characters.`);
  return s;
}

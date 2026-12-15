/**
 * The rotate-after-use queue (0.205, §199, sec.rotation-queue-fairness;
 * docs/connecting.md "Rotate after use"). How the sweep walks the computers,
 * retries a failed staging and says what it did.
 *
 * Until 0.205 the sweep read the 200 OLDEST releases and only then dropped
 * the ones it would not rotate: Linux and macOS, a hold not yet passed, a
 * policy that is off, an acknowledgement since the release, a remote
 * containment pause. Each of those stays matching for ever, so two hundred of
 * them sorting first starved every computer behind them, silently.
 *
 * Now:
 *
 *   1. The database decides what it can (endpoints/rotate-after-use.service.ts
 *      `page`): a release at least an hour old, none staged, a device secret,
 *      no acknowledgement since the release, assigned and not archived, not
 *      Managed Secure Access, not Linux or macOS, not a read-only standard
 *      agent, and not in retry back-off or given up for this release.
 *   2. What it cannot (each policy's hours, a containment pause) is decided
 *      here, page by page, in id order from a persistent cursor that wraps to
 *      the start at the end (`runPass`). A computer passed over is passed
 *      over only until the cursor comes round again, so nothing sorting ahead
 *      of it can hold it back: every computer the database lets through is
 *      visited within passesToVisit(n) passes.
 *   3. A staging that throws is retried with exponential back-off, at most
 *      ROTATE_AFTER_USE_MAX_ATTEMPTS times for one release, then reported as
 *      failed. A staged rotation is done only when the device acknowledges it
 *      (rotation-evidence.ts); one pending longer than ROTATION_OVERDUE_HOURS
 *      is overdue, never "succeeded".
 *
 * Pure: no imports, no clock (now is passed in), no database. The service
 * hands runPass its own page reader, classifier and stager.
 */

/** At most this many rotations are staged in one pass; the rest wait for the next. */
export const ROTATE_AFTER_USE_BATCH = 200;
/** Rows read from the database at a time. */
export const ROTATE_AFTER_USE_PAGE = 200;
/** At most this many rows are visited in one pass (pages of ROTATE_AFTER_USE_PAGE). */
export const ROTATE_AFTER_USE_SCAN = 2000;
/** Failed stagings of one release before it is given up and reported failed (0171's CHECK). */
export const ROTATE_AFTER_USE_MAX_ATTEMPTS = 5;
/** The first retry waits this long; each later one twice the last, up to RETRY_CAP_MS. */
export const RETRY_BASE_MS = 5 * 60_000;
export const RETRY_CAP_MS = 6 * 3_600_000;
/** One instance sweeps at a time: a lease, renewed every page, lost if not renewed in this long. */
export const SWEEP_LEASE_MS = 120_000;

export const JOB_STATES = ['staged', 'retrying', 'failed', 'held'] as const;
export type JobState = (typeof JOB_STATES)[number];

export interface JobFacts {
  state: string;
  disclosedAt: number;
  attempts: number;
  nextAttemptAt: number | null;
}

/** The job is about the release in force now; one about an earlier release counts for nothing. */
export const sameRelease = (job: JobFacts | null, disclosedAt: number): job is JobFacts =>
  !!job && job.disclosedAt === disclosedAt;

/** Failed attempts already made for this release. */
export const attemptsFor = (job: JobFacts | null, disclosedAt: number): number =>
  sameRelease(job, disclosedAt) && job.state !== 'staged' ? job.attempts : 0;

/**
 * Does the job keep this computer out of the pass? Given up for this release,
 * or waiting out a back-off. The database read says the same (the service's
 * `page`); this is the guard after it.
 */
export function jobWaits(job: JobFacts | null, disclosedAt: number, now: number): boolean {
  if (!sameRelease(job, disclosedAt)) return false;
  if (job.state === 'failed') return true;
  return job.state === 'retrying' && job.nextAttemptAt !== null && job.nextAttemptAt > now;
}

/** How long to wait after the n-th failure (n >= 1): base, 2×base, 4×base…, capped. */
export function retryDelayMs(failures: number, baseMs = RETRY_BASE_MS, capMs = RETRY_CAP_MS): number {
  const n = Math.max(1, Math.floor(failures));
  return Math.min(capMs, baseMs * 2 ** Math.min(n - 1, 30));
}

/** After a staging failed: the attempts, the state, and when to try again (never, once given up). */
export function afterFailure(previous: number, now: number, baseMs = RETRY_BASE_MS):
  { attempts: number; state: 'retrying' | 'failed'; nextAttemptAt: number | null } {
  const attempts = Math.min(ROTATE_AFTER_USE_MAX_ATTEMPTS, previous + 1);
  if (attempts >= ROTATE_AFTER_USE_MAX_ATTEMPTS) return { attempts, state: 'failed', nextAttemptAt: null };
  return { attempts, state: 'retrying', nextAttemptAt: now + retryDelayMs(attempts, baseMs) };
}

/** A staging error as recorded: one line, at most 200 characters. Errors carry no password. */
export const errorText = (e: unknown): string =>
  (String((e as Error)?.message ?? e ?? 'unknown error').replace(/\s+/g, ' ').trim() || 'unknown error').slice(0, 200);

/**
 * The most passes it takes to visit every one of `n` rows the database lets
 * through, from anywhere the cursor is: each pass either reaches the end and
 * wraps, or moves the cursor on by at least min(stageCap, scan) rows.
 */
export const passesToVisit = (n: number, stageCap = ROTATE_AFTER_USE_BATCH, scan = ROTATE_AFTER_USE_SCAN): number =>
  Math.ceil(Math.max(0, n) / Math.max(1, Math.min(stageCap, scan))) + 1;

export type Verdict = 'due' | 'not_due' | 'held' | 'skip';
export type StageOutcome = 'staged' | 'lost' | 'failed';

export interface PassCounts {
  scanned: number;
  staged: number;
  /** Due, but a remote containment pause holds it. */
  held: number;
  /** Due, and the staging threw (it backs off, or is given up). */
  failed: number;
  /** Due, but another writer got there first (staged, released again, acknowledged). */
  lost: number;
  /** The hold has not passed, or the policy is off. */
  notDue: number;
  /** Refused by the guard after the database (it should have been filtered there). */
  skipped: number;
}

export interface PassResult extends PassCounts {
  /** Where the next pass starts ('' is the start). */
  cursor: string;
  /** This pass reached the end of the rows and the cursor went back to the start. */
  wrapped: boolean;
}

export interface PassDeps<R extends { id: string }> {
  /** Rows the database lets through with id > after, in id order, at most limit. */
  page(after: string, limit: number): Promise<R[]>;
  /** One verdict per row (each policy's hours, containment, the guards). */
  classify(rows: R[]): Promise<Map<string, Verdict>>;
  stage(row: R, verdict: 'due'): Promise<StageOutcome>;
  held?(row: R): Promise<void>;
}

/**
 * One pass, from `cursor`. Visits at most `scan` rows and stages at most
 * `stageCap`; stops on the row that reached the cap, so the next pass carries
 * on from the row after it. Reaching the end wraps the cursor to ''.
 */
export async function runPass<R extends { id: string }>(deps: PassDeps<R>, opts: {
  cursor: string; pageSize?: number; scan?: number; stageCap?: number;
}): Promise<PassResult> {
  const pageSize = Math.max(1, opts.pageSize ?? ROTATE_AFTER_USE_PAGE);
  const scan = Math.max(1, opts.scan ?? ROTATE_AFTER_USE_SCAN);
  const stageCap = Math.max(1, opts.stageCap ?? ROTATE_AFTER_USE_BATCH);
  const c: PassCounts = { scanned: 0, staged: 0, held: 0, failed: 0, lost: 0, notDue: 0, skipped: 0 };
  let cursor = opts.cursor;
  let wrapped = false;
  outer: while (c.scanned < scan) {
    const limit = Math.min(pageSize, scan - c.scanned);
    const rows = await deps.page(cursor, limit);
    const verdicts = rows.length ? await deps.classify(rows) : new Map<string, Verdict>();
    for (const row of rows) {
      c.scanned++;
      cursor = row.id;
      const v = verdicts.get(row.id) ?? 'skip';
      if (v === 'not_due') c.notDue++;
      else if (v === 'skip') c.skipped++;
      else if (v === 'held') { c.held++; if (deps.held) await deps.held(row); }
      else {
        const out = await deps.stage(row, v);
        if (out === 'staged') c.staged++;
        else if (out === 'failed') c.failed++;
        else c.lost++;
        if (c.staged >= stageCap) break outer;
      }
    }
    if (rows.length < limit) { cursor = ''; wrapped = true; break; }
  }
  return { ...c, cursor, wrapped };
}

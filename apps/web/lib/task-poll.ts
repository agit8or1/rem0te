/**
 * One shared task poll (0.108, UX P1-16, directive §25).
 *
 * The task watcher in the top bar polls the signed-in person's own tasks
 * (`GET /tasks/mine`, small on purpose) every 5 s while one of them moves,
 * and refreshes every task view when that changes: a task finishes, or the
 * in-flight or running count moves. A view (a device's tasks, the Tasks page)
 * therefore polls at the server's fast pace only while it shows a moving task
 * the watcher does not cover: one someone else started, or one with no
 * requester. When every moving task it shows is the viewer's own, it polls at
 * OWN_TASKS_VIEW_MS for the stages in between (queued, handed out), which do
 * not change the watcher's counts. Nothing moving is the server's own pace.
 *
 * Pure: no import, no clock, no request.
 */

export const OWN_TASKS_VIEW_MS = 15_000;

type Moving = { inFlight: boolean; state: string; requestedById: string | null };
type ListLike = { pollMs: number; tasks: readonly Moving[] };

/** How often a task view polls by itself. */
export function viewPollMs(list: ListLike | undefined, me: string | null | undefined, fallback: number): number {
  if (!list) return fallback;
  const moving = list.tasks.filter((t) => t.inFlight && t.state !== 'scheduled');
  if (!moving.length || !me) return list.pollMs;
  return moving.every((t) => t.requestedById === me) ? Math.max(list.pollMs, OWN_TASKS_VIEW_MS) : list.pollMs;
}

/** What the watcher compares between two answers; the views are refreshed when it changes. */
export function pulseOf(mine: { inFlight: number; running: number } | undefined): string | null {
  return mine ? `${mine.inFlight}:${mine.running}` : null;
}

/**
 * Linux maintenance schedules (0.260, §262): the shapes the console edits and
 * the words for a run's state. Pure. The windows themselves are always the
 * server's (linux-maintenance/schedule.ts): nothing here computes one.
 */
import type { Tone } from '@/components/common/status-badge';

export const PHASES = ['scan', 'download', 'install', 'reboot'] as const;
export type Phase = (typeof PHASES)[number];
export const WEEKDAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'] as const;
export type Weekday = (typeof WEEKDAYS)[number];
export const WEEKDAY_NAME: Record<Weekday, string> = { sun: 'Sunday', mon: 'Monday', tue: 'Tuesday', wed: 'Wednesday', thu: 'Thursday', fri: 'Friday', sat: 'Saturday' };
export const WEEKS = ['first', 'second', 'third', 'fourth', 'fifth', 'last'] as const;

type Times = { start: string; end: string };
export type Win =
  | ({ kind: 'once'; date: string } & Times)
  | ({ kind: 'daily' } & Times)
  | ({ kind: 'weekly'; days: Weekday[] } & Times)
  | ({ kind: 'monthly_day'; day: number } & Times)
  | ({ kind: 'monthly_weekday'; week: (typeof WEEKS)[number]; weekday: Weekday } & Times);

export interface Schedule {
  schema: 'rem0te-linux-maintenance/1';
  timezone: string | null;
  scan: Win | null; download: Win | null; install: Win | null; reboot: Win | null;
  excludedWeekdays: Weekday[];
  deadlineDays: number | null;
  retry: { maxAttempts: number; backoffMinutes: number };
  jitterMinutes: number;
  maxConcurrent: number | null;
  maxConcurrentPerSite: number | null;
  bandwidthKBps: number | null;
}

/** An empty schedule: nothing scheduled, nothing excluded. Never the owner's template by default. */
export function blankSchedule(): Schedule {
  return {
    schema: 'rem0te-linux-maintenance/1', timezone: null, scan: null, download: null, install: null, reboot: null,
    excludedWeekdays: [], deadlineDays: null, retry: { maxAttempts: 2, backoffMinutes: 15 }, jitterMinutes: 0,
    maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: null,
  };
}

/** A run's state, in words, with its tone. */
export const RUN_STATUS: Record<string, { tone: Tone; label: string }> = {
  waiting: { tone: 'pending', label: 'Waiting in its window' },
  retry: { tone: 'pending', label: 'Retrying in its window' },
  dispatched: { tone: 'info', label: 'Plan requested' },
  succeeded: { tone: 'success', label: 'Done' },
  failed: { tone: 'critical', label: 'Failed' },
  unavailable: { tone: 'unknown', label: 'Nothing sent: not in this release' },
  missed: { tone: 'warning', label: 'Missed: waits for the next window' },
};

/**
 * Disk forecast alerts (0.239, mon.disk-forecast, §235; docs/monitoring.md
 * "Disk forecast").
 *
 * Pure: no clock, no database. The monitoring sweep hands it one volume's
 * forecast (metrics/disk-forecast.ts, from the stored EndpointDiskSample
 * rows) and the monitor's `days`, and it decides: raise, hold or clear.
 *
 * The monitor kind is DISK_FORECAST. It is opt-in: no code or migration
 * creates one and it is never in RECOMMENDED. One alert per drive letter
 * (driveKeyOf), as DRIVE_FREE, and from 0.246 (§243) one per Linux or macOS
 * mount point (volumeKeyOf), so notification policies, maintenance windows,
 * alert quality rules and PSA tickets apply unchanged. A mount is called a
 * volume in the text ("volume /home"); a drive keeps its 0.239 wording, so an
 * open alert's title does not change under it.
 *
 *   breach  the volume is forecast to be full within `days`, and the
 *           forecast's confidence is not low.
 *   ok      (clears an open alert) the forecast is more than `days` plus a
 *           margin away (FORECAST_CLEAR_MARGIN, so a forecast hovering at
 *           the line does not flap), or the volume is evidently not filling:
 *           space was freed (cleanup), it is flat, or it is shrinking.
 *   hold    anything else: a low-confidence forecast, between the line and
 *           the margin, or no forecast for want of evidence (too few
 *           samples, too short a span, the device stopped reporting, growth
 *           indistinguishable from noise). An open alert stays open and none
 *           is raised: the absence of evidence never clears or raises one.
 */
import { describeForecast, type DiskForecast } from '../metrics/disk-forecast';

/** `days`: alert when full within this many days. Default 14, the default window. */
export const FORECAST_ALERT_DAYS = { min: 1, max: 180, def: 14 } as const;

/** An open alert clears only past days × 1.25, and at least two days past the line. */
export function forecastClearAfter(days: number): number { return Math.max(days * 1.25, days + 2); }

export type ForecastAlertVerdict =
  | { verdict: 'breach'; title: string; detail: Record<string, unknown> }
  | { verdict: 'ok'; note: string }
  | { verdict: 'hold'; reason: string };

/** "drive C:" for a letter, "volume /home" for a mount point (0.246). */
export const volumeWord = (drive: string) => `${drive.startsWith('/') ? 'volume' : 'drive'} ${drive}`;

export function forecastAlertVerdict(i: { name: string; drive: string; days: number; forecast: DiskForecast; freeMb?: number | null; totalMb?: number | null }): ForecastAlertVerdict {
  const f = i.forecast;
  const vol = volumeWord(i.drive);
  if (f.status === 'insufficient') {
    if (f.reason === 'cleanup') return { verdict: 'ok', note: `Cleared: space was freed on ${vol}; the forecast restarts from there.` };
    if (f.reason === 'flat' || f.reason === 'decreasing') return { verdict: 'ok', note: `Cleared: ${vol} is no longer filling (${f.reason === 'flat' ? 'level' : 'shrinking'} over the last ${f.windowDays} days).` };
    return { verdict: 'hold', reason: f.reason };
  }
  if (f.daysToFull <= i.days) {
    if (f.confidence === 'low') return { verdict: 'hold', reason: 'low_confidence' };
    const d = Math.round(f.daysToFull);
    return {
      verdict: 'breach',
      title: `${i.name}: ${vol} forecast full in ${d < 1 ? 'under a day' : `about ${d} day${d === 1 ? '' : 's'}`}`,
      detail: {
        drive: i.drive, thresholdDays: i.days, daysToFull: f.daysToFull, daysSoonest: f.daysSoonest, daysLatest: f.daysLatest,
        fullAt: f.fullAt === null ? null : new Date(f.fullAt).toISOString(), ratePerDay: f.ratePerDay, rateLow: f.rateLow, rateHigh: f.rateHigh,
        usedPercent: f.level, lastUsed: f.lastUsed, lastAt: f.lastAt === null ? null : new Date(f.lastAt).toISOString(),
        windowDays: f.windowDays, points: f.points, spanDays: f.spanDays, cleanupAt: f.cleanupAt === null ? null : new Date(f.cleanupAt).toISOString(),
        confidence: f.confidence, method: 'theil-sen', basis: describeForecast(f),
        freeMb: i.freeMb ?? null, totalMb: i.totalMb ?? null,
      },
    };
  }
  if (f.daysToFull > forecastClearAfter(i.days)) return { verdict: 'ok', note: `Cleared: ${vol} is now forecast to fill in more than ${i.days} days.` };
  return { verdict: 'hold', reason: 'margin' };
}

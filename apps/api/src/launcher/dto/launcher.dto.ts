import { IsIn, IsInt, IsOptional, IsString, Length, Max, Min } from 'class-validator';
import { LAUNCH_FAILURE_REASONS, LAUNCHER_CONFIG_STATES, LAUNCHER_PROCESS_STATES, TRANSPORT_REASONS } from '../../sessions/connect-timeline';

export class IssueLauncherTokenDto {
  @IsOptional()
  @IsString()
  endpointId?: string;

  @IsOptional()
  @IsString()
  adHocRustdeskId?: string;

  @IsOptional()
  @IsString()
  sessionId?: string;

  @IsOptional()
  @IsIn(['control', 'view_only', 'elevated', 'unattended'])
  mode?: 'control' | 'view_only' | 'elevated' | 'unattended';
}

/**
 * 0.200.0 (§195): what the desktop launcher may say about one session, with the
 * report credential it was handed at redemption (Authorization: Bearer).
 * Only what it can observe on the technician's computer: RustDesk started or
 * could not be started, what became of that process for a few seconds, and
 * whether this server's hbbs and hbbr answered a TCP connect. Never a
 * connection, consent or an end: the launcher cannot see them. Reasons are
 * the Connect script's closed lists (sessions/connect-timeline.ts); anything
 * else is a 400.
 */
export const LAUNCHER_REPORT_EVENTS = ['client_opened', 'client_launch_failed', 'transport_reported', 'client_process_observed'] as const;

export class LauncherReportDto {
  @IsIn(LAUNCHER_REPORT_EVENTS)
  event!: (typeof LAUNCHER_REPORT_EVENTS)[number];

  @IsOptional()
  @IsIn([...LAUNCH_FAILURE_REASONS, ...TRANSPORT_REASONS])
  reason?: string;

  @IsOptional() @IsString() @Length(0, 200)
  detail?: string;

  /** client_opened: what `rustdesk --config` did before the launch. */
  @IsOptional() @IsIn(LAUNCHER_CONFIG_STATES)
  config?: (typeof LAUNCHER_CONFIG_STATES)[number];

  /** client_process_observed: still running, or exited, at the end of the watch. */
  @IsOptional() @IsIn(LAUNCHER_PROCESS_STATES)
  process?: (typeof LAUNCHER_PROCESS_STATES)[number];

  @IsOptional() @IsInt() @Min(-2147483648) @Max(2147483647)
  exitCode?: number;

  /** How long the launcher watched, in milliseconds. */
  @IsOptional() @IsInt() @Min(0) @Max(60000)
  observedMs?: number;
}

import { ConsoleLogger, type LogLevel } from '@nestjs/common';

/**
 * 0.325.4 (§351): one log entry is one line. The API's log is plain text, and
 * a message often carries something a device, a peer or a request supplied
 * (a name, an error from a remote system); a CR or LF in it used to start a
 * line that read like the API's own. Control characters (and the Unicode line
 * and paragraph separators) in a message are written as \xNN escapes. A
 * stack trace is passed separately and keeps its lines.
 */
export function oneLine(message: string): string {
  // eslint-disable-next-line no-control-regex -- control characters are exactly what this escapes
  return message.replace(/[\u0000-\u0008\u000a-\u001f\u007f\u2028\u2029]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
}

export class SafeConsoleLogger extends ConsoleLogger {
  protected printMessages(messages: unknown[], context?: string, logLevel?: LogLevel, writeStreamType?: 'stdout' | 'stderr', errorStack?: unknown, params?: Record<string, unknown>): void {
    super.printMessages(messages.map((m) => (typeof m === 'string' ? oneLine(m) : m)), context, logLevel, writeStreamType, errorStack, params);
  }
}

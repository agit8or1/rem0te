import { execFile } from 'node:child_process';

/**
 * The API's bounded way to run one of a few fixed, read-only host programs
 * (0.325.0, §348). Every caller names an absolute binary from FIXED_BINARIES
 * and an argument array; there is no shell, the child gets a minimal
 * environment (never the API's own, which carries the database URL, the JWT
 * and encryption secrets), a fixed working directory, a timeout that kills,
 * and a cap on what it may print. The exit status and the reason a run failed
 * are returned, never thrown, so a missing or hung tool degrades a status page
 * instead of hanging it.
 *
 * Other exec sites in the API (the host runner, the MSI builder, network
 * probes) keep their own section's contract; §348's allowlist names each one.
 */

/** The only programs runFixed will start. Absolute paths: no PATH lookup. */
export const FIXED_BINARIES = [
  '/usr/bin/df', '/usr/bin/systemctl', '/usr/bin/hbbs', '/usr/bin/hbbr', '/usr/bin/sqlite3',
] as const;
export type FixedBinary = (typeof FIXED_BINARIES)[number];

/** The sqlite3 tool, for the two read-only readers (hbbs peers, the winget index). */
export const SQLITE3_PATH: FixedBinary = '/usr/bin/sqlite3';

/** The whole environment a fixed program sees. */
export const FIXED_EXEC_ENV: Readonly<Record<string, string>> = Object.freeze({ PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', LC_ALL: 'C' });

export type FixedExecError = 'refused' | 'not_found' | 'timeout' | 'output_cap' | 'failed' | null;
export interface FixedExecResult {
  stdout: string;
  /** The exit status, or null when the program did not run to an exit. */
  status: number | null;
  /** Why the run did not finish normally; null when it exited (whatever the status). */
  error: FixedExecError;
}

/** An argument is a string with no NUL and a bounded length; anything else is refused before a process starts. */
export function validFixedArgs(args: readonly unknown[]): args is readonly string[] {
  return args.length <= 32 && args.every((a) => typeof a === 'string' && a.length <= 8192 && !a.includes('\0'));
}

export function runFixed(
  bin: FixedBinary,
  args: readonly string[],
  opts: { timeoutMs: number; maxBytes: number },
): Promise<FixedExecResult> {
  return new Promise((resolve) => {
    if (!(FIXED_BINARIES as readonly string[]).includes(bin) || !validFixedArgs(args)) {
      resolve({ stdout: '', status: null, error: 'refused' });
      return;
    }
    const timeout = Math.min(Math.max(1, Math.trunc(opts.timeoutMs)), 120_000);
    const maxBuffer = Math.min(Math.max(1024, Math.trunc(opts.maxBytes)), 64 * 1024 * 1024);
    // nosemgrep: javascript.lang.security.detect-child-process.detect-child-process -- an allowlisted absolute binary, an argument array, no shell (0.325.0, §348)
    execFile(bin, [...args], {
      shell: false, cwd: '/', env: { ...FIXED_EXEC_ENV }, timeout, killSignal: 'SIGKILL', maxBuffer, windowsHide: true, encoding: 'utf8',
    }, (err, stdout) => {
      const out = typeof stdout === 'string' ? stdout : '';
      if (!err) { resolve({ stdout: out, status: 0, error: null }); return; }
      const e = err as NodeJS.ErrnoException & { code?: unknown; killed?: boolean; signal?: string | null };
      if (e.code === 'ENOENT') resolve({ stdout: '', status: null, error: 'not_found' });
      else if (e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') resolve({ stdout: '', status: null, error: 'output_cap' });
      else if (e.killed || e.signal) resolve({ stdout: '', status: null, error: 'timeout' });
      // A non-zero exit still ran: `systemctl is-active` exits 3 for "inactive" and says so.
      else if (typeof e.code === 'number') resolve({ stdout: out, status: e.code, error: null });
      else resolve({ stdout: '', status: null, error: 'failed' });
    });
  });
}

/**
 * Per-user printers (0.311, §236, dm.printer-inventory-per-user; the owner's
 * decision of 2026-12-28).
 *
 * The SYSTEM inventory reads each loaded user hive's Printers\Connections
 * key names and its default printer (windows-script.ts, the guarded per-user
 * printer block). This keeps exactly the account (its SID and the name the
 * SID translates to), each connection's print server and printer name, and
 * the default. Configuration only: no job, document, credential or password
 * is carried, and anything else that arrives is dropped. Pure.
 */

export const USER_PRINTER_ACCOUNTS_MAX = 20;
export const USER_PRINTER_CONNECTIONS_MAX = 32;
const SID_RE = /^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}$/;

export interface UserPrinters {
  sid: string;
  account: string | null;
  connections: { server: string; name: string }[];
  defaultPrinter: string | null;
}

function text(v: unknown, max: number): string | null {
  if (typeof v !== 'string') return null;
  // eslint-disable-next-line no-control-regex -- control characters are exactly what is removed
  const t = v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  return t ? t.slice(0, max) : null;
}

/** The agent's list, kept to its fields; undefined when it sent none (the stored list stays). */
export function sanitizeUserPrinters(v: unknown): UserPrinters[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: UserPrinters[] = [];
  const seen = new Set<string>();
  for (const x of v.slice(0, USER_PRINTER_ACCOUNTS_MAX * 2)) {
    const o = (x ?? {}) as Record<string, unknown>;
    if (typeof o.sid !== 'string' || !SID_RE.test(o.sid) || seen.has(o.sid)) continue;
    seen.add(o.sid);
    const conns: UserPrinters['connections'] = [];
    const cs = new Set<string>();
    for (const c of Array.isArray(o.connections) ? o.connections.slice(0, USER_PRINTER_CONNECTIONS_MAX * 2) : []) {
      const r = (c ?? {}) as Record<string, unknown>;
      const server = text(r.server, 128), name = text(r.name, 128);
      if (!server || !name || cs.has(`${server}\\${name}`.toLowerCase())) continue;
      cs.add(`${server}\\${name}`.toLowerCase());
      conns.push({ server, name });
      if (conns.length >= USER_PRINTER_CONNECTIONS_MAX) break;
    }
    out.push({ sid: o.sid, account: text(o.account, 256), connections: conns, defaultPrinter: text(o.defaultPrinter, 256) });
    if (out.length >= USER_PRINTER_ACCOUNTS_MAX) break;
  }
  return out;
}

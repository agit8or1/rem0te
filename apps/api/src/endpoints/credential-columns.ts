/**
 * 0.233.6 (§308, sec.computer-answer-credential-fields): the credential
 * columns a computer answer never carries.
 *
 * The computer reads (list, detail, "my computers", connected) and writes
 * (create, update, archive, restore) return the Endpoint row as Prisma reads
 * it, which is every scalar column. Two of those columns belong to the
 * standard tray's device credential: `trayKeyId` (its lookup half) and
 * `trayKeyHash` (the SHA-256 of its secret). A support session's
 * `telemetryTokenHash` (the SHA-256 of the token in a Connect script) rides
 * along in the detail answer's `supportSessions`. No page reads any of them,
 * and until 0.233.6 every one was returned. They are removed here, in place,
 * for every caller.
 *
 * check-security-invariants.mjs §308 compares these lists with the schema:
 * a new Endpoint or SupportSession column named like a credential has to be
 * listed here (or given a reason there) before CI passes.
 */
// Keep the worker build digest internal to inventory and signed-build checks.
export const ENDPOINT_CREDENTIAL_COLUMNS = ['trayKeyId', 'trayKeyHash', 'linuxWorkerSha256', 'macosWorkerSha256'] as const;
export const SUPPORT_SESSION_CREDENTIAL_COLUMNS = ['telemetryTokenHash'] as const;

/** Removes the credential columns from a computer row and its support sessions. */
export function stripEndpointCredentials<T>(row: T): T {
  if (!row || typeof row !== 'object') return row;
  const r = row as unknown as Record<string, unknown>;
  for (const k of ENDPOINT_CREDENTIAL_COLUMNS) if (k in r) delete r[k];
  if (Array.isArray(r.supportSessions)) {
    for (const s of r.supportSessions as Array<Record<string, unknown> | null>) {
      if (!s || typeof s !== 'object') continue;
      for (const k of SUPPORT_SESSION_CREDENTIAL_COLUMNS) if (k in s) delete s[k];
    }
  }
  return row;
}

/**
 * The reviewed Agit8or Connect catalog as a startup trust anchor (0.271,
 * §274). The kit's catalog is vendored byte for byte; its manifest digest is
 * pinned here, separately from the files, and verifyCatalogRelease checks
 * every file against the manifest before anything uses it. A mismatch keeps
 * Connect off (the routes answer 404 and the console draws nothing); it
 * never falls back to an unverified catalog.
 *
 * The scopes this installation offers peers are rem0te's own. K1 offered
 * `connection:read` only. From 0.273 (§276, K3) `customers:discover` (read the
 * businesses explicitly offered on that connection, customer-directory/1) and
 * `events:publish` (send tenant events for a business the administrator linked
 * and granted, the sync engine's inbound half) are available too, which is the
 * approved path K2 lacked: each is granted only by an administrator's approval
 * of what the peer asked for (pairing approval or Permissions, both asking
 * `connect.pair`), never by default, and either alone grants nothing per
 * business: an event still needs an active tenant grant, and a grant needs the
 * administrator's link. There is no high_risk or admin scope: this host has no
 * second-administrator approval, so elevated scopes are unavailable
 * (PROTOCOL.md §7.3, last rule).
 */
import { existsSync, readFileSync } from 'node:fs';
import * as path from 'node:path';
import { Catalog, verifyCatalogRelease } from './vendor/agit8or-connect/src/index.ts';
import type { Catalog as ApplicationCatalog } from './vendor/agit8or-connect/src/catalog.ts';

/** Catalog 0.4.0 at agit8or-connect 34da9982e3990275e0b738a4558086252b5474b1 (tools/host_kit.py PIN). */
export const PINNED_CATALOG_SHA256 = 'c7f8ad36c7ebc59426510bfde6363726652437d0fd813211220a951fdbaa1332';
export const UPSTREAM_COMMIT = '34da9982e3990275e0b738a4558086252b5474b1';
export const SDK_VERSION = '1.3.0-rc.1';

export const VENDOR_DIR = path.join(__dirname, 'vendor', 'agit8or-connect');

/** rem0te's inbound scope catalog (what a peer may ask this installation for). */
export const OUR_SCOPES = new Catalog([
  { name: 'connection:read', risk: 'read', available: true, description: 'Read this connection: granted scopes, event types and grants.' },
  { name: 'events:publish', risk: 'write', available: true, description: 'Send tenant events for businesses this installation linked and granted to this connection.', events: [] },
  { name: 'customers:discover', risk: 'read', available: true, description: 'List the businesses explicitly offered on this connection (customer-directory/1): id and name only.' },
]);

/** Event types this installation accepts in K1: connection-level only. A tenant event is refused (event_type_not_allowed). */
export const ACCEPTED_EVENTS = ['connect.test', 'connect.connection.revoked'];

export interface HostJson { app: string; hub: string; role: string; allowed_peers: string[]; catalog_sha256: string; candidate_extensions: Record<string, number[]> }

let cached: { catalog: ApplicationCatalog; host: HostJson } | { error: string } | null = null;

/** Verify the vendored catalog against the pin once per process. */
export function trustedCatalog(): { catalog: ApplicationCatalog; host: HostJson } | { error: string } {
  if (cached) return cached;
  try {
    const catalog = verifyCatalogRelease(path.join(VENDOR_DIR, 'catalog'), { pinnedManifestSha256: PINNED_CATALOG_SHA256, minVersion: '0.4.0' });
    const hostFile = path.join(VENDOR_DIR, 'host.json');
    if (!existsSync(hostFile)) throw new Error('host.json missing');
    const host = JSON.parse(readFileSync(hostFile, 'utf8')) as HostJson;
    if (host.catalog_sha256 !== PINNED_CATALOG_SHA256 || host.app !== 'rem0te' || !Array.isArray(host.allowed_peers)) throw new Error('host.json does not match the pinned catalog');
    cached = { catalog, host };
  } catch (e) {
    cached = { error: (e as { code?: string }).code ?? (e as Error).message.slice(0, 120) };
  }
  return cached;
}

/** Application types this installation may pair with (host.json allowed_peers: the hub only). */
export function allowedPeers(): string[] {
  const t = trustedCatalog();
  return 'error' in t ? [] : [...t.host.allowed_peers];
}

/** The minimum protocol revision the catalog sets for a peer application, if any. */
export function minimumRevision(appType: string): string | null {
  const t = trustedCatalog();
  if ('error' in t) return null;
  const app = t.catalog.application(appType);
  const v = app?.minimum_versions?.protocol_revision;
  return typeof v === 'string' ? v : null;
}

/**
 * 0.270 (§273, mon.snmp-network): words for the network monitors page.
 * Pure, so the page and its tests read the same text. The server decides
 * every status; this only names it.
 */
import type { NetworkMonitorKind, NetworkMonitorView } from './api-client';

export const CHECK_LABEL: Record<NetworkMonitorKind, string> = { PING: 'Ping', TCP: 'TCP port', HTTP: 'HTTP(S)', SNMP: 'SNMP' };

export type SnmpRow = { oid: string; label: string; op: 'present' | 'eq' | 'ne' | 'lt' | 'le' | 'gt' | 'ge' | 'contains'; value: string | number | null };

/** The server's reason codes (network-monitor.ts reasonText), in the console's words. */
export const REASON_TEXT: Record<string, string> = {
  refused: 'Connection refused', timeout: 'No answer within the timeout', no_reply: 'No ping reply', unreachable: 'Network unreachable',
  unresolved: 'The name did not resolve', status_mismatch: 'Unexpected HTTP status', keyword_missing: 'The expected text is missing',
  keyword_present: 'The unwanted text is present', cert_expiring: 'The certificate expires soon', tls_failed: 'The TLS certificate or handshake failed',
  oid_missing: 'An OID is missing on the device', threshold: 'An SNMP value is outside its threshold', not_numeric: 'An SNMP value is not a number',
  snmp_auth: 'The device refused the community or passphrase', snmp_error: 'The SNMP agent answered with an error', snmp_malformed: 'The SNMP answer was malformed',
  icmp_unavailable: 'This server may not send ICMP (ping): not known', blocked: 'The address is never checked (link-local, metadata or reserved): not known',
  not_allowlisted: 'A private address outside the server allowlist: not known. Use an agent on that network, or ask a Platform Admin.',
  dns_error: 'The name could not be looked up: not known', agent_error: 'The agent could not run the test: not known',
  not_delivered: 'The person who saved this lost access to the agent device: not known. Save it again as someone who has.',
  expired: 'The agent did not check in: not known', agent_missing: 'The agent device is gone or not eligible: not known',
  secret_unreadable: 'The stored secret could not be read: not known. Enter it again.', error: 'The check failed', ping_error: 'Ping failed to run: not known',
  body_unread: 'The page could not be read: not known', cert_unread: 'The certificate could not be read: not known',
};

export function describeTarget(m: Pick<NetworkMonitorView, 'kind' | 'host' | 'port' | 'params'>): string {
  if (m.kind === 'PING') return m.host;
  if (m.kind === 'HTTP') {
    const p = m.params as { scheme?: string; path?: string };
    const def = (p.scheme === 'https' && m.port === 443) || (p.scheme === 'http' && m.port === 80);
    return `${p.scheme ?? 'https'}://${m.host.includes(':') ? `[${m.host}]` : m.host}${def ? '' : `:${m.port}`}${p.path ?? '/'}`;
  }
  if (m.kind === 'SNMP') {
    const p = m.params as { version?: string; checks?: unknown[] };
    return `${m.host}:${m.port} · v${p.version ?? '?'} · ${(p.checks ?? []).length} OID${(p.checks ?? []).length === 1 ? '' : 's'}`;
  }
  return `${m.host}:${m.port}`;
}

/** The badge: always a word. Off is neutral; never checked is pending; unknown is never up. */
export function statusOf(m: Pick<NetworkMonitorView, 'enabled' | 'state'>): { tone: 'success' | 'critical' | 'unknown' | 'pending' | 'neutral'; label: string } {
  if (!m.enabled) return { tone: 'neutral', label: 'Off' };
  switch (m.state.status) {
    case 'up': return { tone: 'success', label: 'Up' };
    case 'down': return { tone: 'critical', label: m.state.consecutiveFailures > 1 ? `Down (${m.state.consecutiveFailures} in a row)` : 'Down' };
    case 'unknown': return { tone: 'unknown', label: 'Unknown' };
    default: return { tone: 'pending', label: 'Not checked yet' };
  }
}

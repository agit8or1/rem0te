/**
 * Security event webhooks, in words (0.132, sec.webhooks, §124). Pure: no
 * import, no fetch, no clock. What is sent, when and where is the server's
 * (apps/api/src/security-center/webhooks.ts and the sweep); this file only
 * names it. The page never holds a webhook's URL or secret after saving:
 * the server returns the host only.
 */

export type WebhookEvent = 'finding.status_changed' | 'exception.granted' | 'exception.ended' | 'policy.drift';
export type DeliveryState = 'pending' | 'delivered' | 'failed' | 'expired' | 'cancelled';

export interface WebhookView {
  id: string; customerId: string; customerName: string; label: string | null; host: string; signed: true;
  events: WebhookEvent[]; enabled: boolean; deleted: boolean; activeSince: string | null; createdAt: string; updatedAt: string;
  health: { lastAttemptAt: string | null; lastSuccessAt: string | null; lastResult: string | null; failuresInRow: number; dropped: number };
  queue: Record<DeliveryState, number>;
}
export interface WebhookList {
  customerId: string | null;
  events: { id: WebhookEvent; label: string }[];
  limits: { perBusiness: number; maxPending: number; maxAttempts: number };
  webhooks: WebhookView[];
}
export interface DeliveryRow {
  id: string; type: WebhookEvent; sequence: number; state: DeliveryState; attempts: number; lastResult: string | null;
  createdAt: string; lastAttemptAt: string | null; deliveredAt: string | null; nextAttemptAt: string | null;
}

export const STATE_LABEL: Readonly<Record<DeliveryState, string>> = {
  pending: 'Waiting', delivered: 'Delivered', failed: 'Failed', expired: 'Expired', cancelled: 'Cancelled',
};
export const STATE_TONE: Readonly<Record<DeliveryState, 'info' | 'success' | 'critical' | 'neutral'>> = {
  pending: 'info', delivered: 'success', failed: 'critical', expired: 'neutral', cancelled: 'neutral',
};
export const EVENT_SHORT: Readonly<Record<WebhookEvent, string>> = {
  'finding.status_changed': 'Finding fails or recovers',
  'exception.granted': 'Exception granted',
  'exception.ended': 'Exception ended',
  'policy.drift': 'Policy compliance changes',
};

/** A secret the server will accept: 16–256 printable characters, no spaces. */
export const secretOk = (s: string) => s.length >= 16 && s.length <= 256 && /^[\x21-\x7e]+$/.test(s);
export const LABEL_MAX = 60;

/** What a webhook's last result means, in words. Never the receiver's text: the server keeps only a status or a code. */
export function resultText(r: string | null): string {
  if (!r) return 'Nothing sent yet';
  if (r === 'PAUSED') return 'Held by a containment pause';
  if (r === 'SECRET_UNREADABLE') return 'The signing secret cannot be read on this server; save a new one';
  if (/^HTTP 2\d\d$/.test(r)) return `Accepted (${r})`;
  if (/^HTTP \d{3}$/.test(r)) return `Refused by the receiver (${r})`;
  const words: Record<string, string> = {
    TIMEOUT: 'The receiver did not answer in time', TLS_FAILED: 'The certificate was not valid', REDIRECT_REFUSED: 'The receiver redirected (never followed)',
    UNRESOLVED: 'The host name did not resolve', ADDRESS_REFUSED: 'The host resolved to a private or reserved address', RESPONSE_TOO_LARGE: 'The answer was too large',
    URL_REFUSED: 'The address is no longer allowed', NETWORK: 'The connection failed',
  };
  return words[r] ?? r;
}

/** Health in one word, from the server's facts only. */
export function healthOf(w: Pick<WebhookView, 'enabled' | 'deleted' | 'health'>): { tone: 'success' | 'warning' | 'critical' | 'neutral' | 'info'; label: string } {
  if (w.deleted) return { tone: 'neutral', label: 'Deleted' };
  if (!w.enabled) return { tone: 'neutral', label: 'Off' };
  if (w.health.lastResult === 'PAUSED') return { tone: 'warning', label: 'Paused' };
  if (w.health.failuresInRow >= 3) return { tone: 'critical', label: 'Failing' };
  if (w.health.failuresInRow > 0) return { tone: 'warning', label: 'Retrying' };
  if (w.health.lastSuccessAt) return { tone: 'success', label: 'Delivering' };
  return { tone: 'info', label: 'On, nothing sent yet' };
}

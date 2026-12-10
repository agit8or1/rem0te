/**
 * 0.183 (§173, outbound L-1): the one send path for alert webhooks — a
 * monitoring notification policy's destinations and the platform's security
 * alert destinations. Before 0.183 both were a plain fetch after a syntax
 * check, so a Business Owner's destination whose name later resolved to
 * 127.0.0.1, 10.x or 169.254.169.254 had the API connect there from inside
 * the network on every escalation.
 *
 *   https  always through safePost: the name is resolved and every address
 *          judged on each send (public only), the connection is made to the
 *          checked address with the name kept for SNI and certificate checks,
 *          redirects refused, bounded time and size;
 *   http   only to loopback, and only where the destination was saved by a
 *          Platform Admin (`allowLoopback`: the global monitoring policy and
 *          the security alert destinations), as validatePeerUrl has always
 *          allowed. A customer's destination never gets this.
 *
 * Never throws: answers ok and a short status (an HTTP status or an error
 * code, never the receiver's text).
 */
import { safePost, OutboundError } from './safe-https';
import { validatePeerUrl } from '../integration/peers';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export async function postAlertWebhook(
  rawUrl: string,
  headers: Record<string, string>,
  body: string,
  opts: { allowLoopback: boolean; timeoutMs?: number },
): Promise<{ ok: boolean; status: string }> {
  const timeoutMs = opts.timeoutMs ?? 5000;
  let u: URL;
  try { u = validatePeerUrl(rawUrl, 'alert destination'); } catch { return { ok: false, status: 'URL_REFUSED' }; }
  if (u.protocol === 'http:') {
    if (!opts.allowLoopback || !LOOPBACK_HOSTS.has(u.hostname)) return { ok: false, status: 'URL_REFUSED' };
    try {
      const r = await fetch(u, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs), headers, body });
      await r.body?.cancel().catch(() => undefined);
      return { ok: r.ok, status: `HTTP ${r.status}` };
    } catch (e) {
      return { ok: false, status: (e as Error).name || 'error' };
    }
  }
  try {
    const r = await safePost(u.toString(), headers, body, { timeoutMs, maxBytes: 64 * 1024 });
    return { ok: r.status >= 200 && r.status < 300, status: `HTTP ${r.status}` };
  } catch (e) {
    return { ok: false, status: e instanceof OutboundError ? e.code : (e as Error).name || 'error' };
  }
}

/**
 * "Open in the PSA" links for tickets (0.154, ux.p1-12; §146).
 *
 * A ticket's URL comes from the PSA's reply (or a webhook receiver's), so
 * until 0.154 the console only ever showed it as text. A connector may now
 * name the one host its tickets live on (`ticketLinkHost`); a ticket's URL
 * becomes a link only when it is https, carries no user name or password, no
 * port, and its host is exactly that host. Anything else stays text.
 *
 * Pure: no imports, no clock. apps/web/lib/ticket-link.ts is a byte-identical
 * copy, so the console decides exactly as the server does.
 */

/** One DNS label: 1–63 letters, digits and hyphens. A hyphen may not start or end it (checked apart). */
const LABEL_RE = /^[a-z0-9-]{1,63}$/;
/** The last label: a letter first, at least two characters. */
const TLD_RE = /^[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/**
 * A DNS name: lower-case labels of letters, digits and hyphens, at least one
 * dot, 4 to 253 characters. The same rule as 0142's CHECK.
 */
export function isTicketLinkHost(h: string): boolean {
  if (h.length < 4 || h.length > 253) return false;
  const labels = h.split('.');
  if (labels.length < 2) return false;
  const ok = (l: string) => LABEL_RE.test(l) && !l.startsWith('-') && !l.endsWith('-');
  return labels.every(ok) && TLD_RE.test(labels[labels.length - 1]);
}

/** The host a person typed, lower-cased and checked; null when it is not a plain public DNS name. */
export function parseTicketLinkHost(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const h = raw.trim().toLowerCase();
  if (!isTicketLinkHost(h)) return null;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return null;
  return h;
}

/** The ticket's URL, when it may be a link; null when it stays text. */
export function ticketLink(url: string | null | undefined, host: string | null | undefined): string | null {
  if (!url || !host || url.length > 2048) return null;
  let u: URL;
  try { u = new URL(url); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return null;
  if (u.hostname !== host) return null;
  return u.toString();
}

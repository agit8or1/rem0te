/**
 * Durable rotation evidence (0.162, §153). What the server can say about one
 * computer's permanent RustDesk password, from four RustdeskNode columns
 * (migration 0147) and the staged rotation:
 *
 *   passwordDisclosedAt   the last time the permanent password was handed to
 *                         a person or a launcher (written after the release's
 *                         audit row and before the password leaves);
 *   rotationRequestedAt   the last time a rotation was staged (kept after it
 *                         is acknowledged);
 *   rotationDeliveredAt   when the device's heartbeat was first handed the
 *                         staged password (null again at every new staging);
 *   rotationAckAt         the last time the device acknowledged a rotation
 *                         (confirm-rotation with the right digest).
 *
 * A rotation is DONE only when the device acknowledged it. Delivered is not
 * done: the heartbeat handed the password over, nothing more. An offline
 * device stays pending, and its old password keeps working, until it comes
 * back and acknowledges. Overdue is pending longer than
 * ROTATION_OVERDUE_HOURS, computed on read; nothing sweeps it.
 *
 * The acknowledgement proves only that the agent received the password and
 * said it applied it, not that RustDesk accepted it (the standard heartbeat
 * does not read it back). Real-endpoint verification is still owed.
 *
 * Pure: no imports; the time is passed in.
 */

export const ROTATION_OVERDUE_HOURS = 24;
const OVERDUE_MS = ROTATION_OVERDUE_HOURS * 3600_000;

export const ROTATION_STATES = ['none', 'staged', 'delivered', 'acknowledged'] as const;
export type RotationState = (typeof ROTATION_STATES)[number];

type When = Date | string | null | undefined;
export interface RotationFacts {
  pendingPasswordAt: When;
  rotationRequestedAt?: When;
  rotationDeliveredAt?: When;
  rotationAckAt?: When;
  passwordDisclosedAt?: When;
}

export interface RotationEvidence {
  state: RotationState;
  pending: boolean;
  overdue: boolean;
  overdueSince: string | null;
  stagedAt: string | null;
  requestedAt: string | null;
  deliveredAt: string | null;
  acknowledgedAt: string | null;
  disclosedAt: string | null;
  /** The password was handed out after the last acknowledged rotation (or none was ever acknowledged). */
  disclosedSinceRotation: boolean;
  text: string;
}

const ms = (v: When): number | null => {
  if (v === null || v === undefined) return null;
  const t = v instanceof Date ? v.getTime() : Date.parse(v);
  return Number.isFinite(t) ? t : null;
};
const iso = (t: number | null) => (t === null ? null : new Date(t).toISOString());

export function rotationEvidence(f: RotationFacts, nowMs: number): RotationEvidence {
  const staged = ms(f.pendingPasswordAt), delivered = ms(f.rotationDeliveredAt), ack = ms(f.rotationAckAt);
  const disclosed = ms(f.passwordDisclosedAt), requested = ms(f.rotationRequestedAt);
  const pending = staged !== null;
  const wasDelivered = pending && delivered !== null && delivered >= staged!;
  const state: RotationState = pending ? (wasDelivered ? 'delivered' : 'staged') : ack !== null ? 'acknowledged' : 'none';
  const overdue = pending && nowMs - staged! > OVERDUE_MS;
  const disclosedSinceRotation = disclosed !== null && (ack === null || ack < disclosed);
  const text = state === 'staged'
    ? 'Staged, not yet handed to the device. The old password keeps working until the device acknowledges a new one.'
    : state === 'delivered'
      ? 'Handed to the device, not yet acknowledged. It is not done: the old password keeps working until the device acknowledges.'
      : state === 'acknowledged'
        ? 'Acknowledged by the device. The acknowledgement says the agent applied it; RustDesk itself is not read back.'
        : 'No rotation recorded.';
  return {
    state, pending, overdue,
    overdueSince: overdue ? iso(staged! + OVERDUE_MS) : null,
    stagedAt: iso(staged), requestedAt: iso(requested), deliveredAt: wasDelivered ? iso(delivered) : null,
    acknowledgedAt: iso(ack), disclosedAt: iso(disclosed), disclosedSinceRotation,
    text: overdue ? `${text} Overdue: pending for more than ${ROTATION_OVERDUE_HOURS} hours.` : text,
  };
}

/** Candidates for "rotate previously disclosed credentials": disclosed since the last acknowledged rotation, and none pending. */
export const needsRotation = (f: RotationFacts): boolean => {
  const e = rotationEvidence(f, 0);
  return e.disclosedSinceRotation && !e.pending;
};

/** Bulk rotation is bounded: at most this many computers in one request. */
export const BULK_ROTATE_MAX = 50;

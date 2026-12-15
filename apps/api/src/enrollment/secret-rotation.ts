// Device-secret rotation (§198, sec.agent-device-secret-rotation). The rules
// in one pure module, so the e2e suite and the invariant check read the same
// ones EnrollmentService and EndpointsService apply.
//
// The protocol, in order:
//
//   1. Someone who may edit the computer asks for it (POST
//      /endpoints/:id/rotate-device-secret, computers:edit, audited). Only an
//      agent that has said it can rotate (`agentSecretRotation` on its
//      heartbeat) is asked.
//   2. The agent's next authenticated heartbeat — a real one, from the agent
//      that may act, with no signed plan in flight for the computer — carries
//      `rotateSecret: true`. Nothing else: no value, no nonce.
//   3. The agent makes a new secret itself, from its own random source, the
//      way its installer made the first one, keeps it beside the current one
//      (never in place of it), and sends only its SHA-256 to
//      /enrollment/rotate-secret, authenticated with the CURRENT secret. The
//      server keeps that digest as pendingSecretHash.
//   4. The agent presents the new secret to /enrollment/rotate-secret/confirm.
//      Only there, and only while it is the pending one, is it accepted: the
//      digest becomes agentSecretHash in one conditional update, and the old
//      digest becomes retiredSecretHash. From that moment the old secret is
//      refused everywhere, and a heartbeat offering it is audited as
//      `secret_retired` and never recorded as a candidate an operator could
//      accept.
//   5. Only after the server confirmed does the agent replace its secret.
//
// A lost answer at step 3 or 4 does not lock the agent out: it keeps the new
// secret beside the old one and, at its next run, presents it to the confirm
// route first. A secret that is already current is confirmed again (the
// answer that was lost), a pending one is confirmed now, and one the server
// does not know is refused (401) and dropped, leaving the old one in use.
//
// No secret ever reaches the server except as the authenticator of a call,
// exactly as every heartbeat already sends it over TLS; the new one travels
// first as a digest and then once as the authenticator of the confirm.

/** What an agent that can rotate reports as `agentSecretRotation`. */
export const SECRET_ROTATION_PROTOCOL = 1;

/** A SHA-256 digest as the agents send it: 64 lowercase hex characters. */
export const SECRET_DIGEST_RE = /^[0-9a-f]{64}$/;

/**
 * A new secret, as presented to the confirm route: at least 32 characters of
 * the URL-safe base64 alphabet. Both agents make 43 (32 random bytes on
 * Windows, 43 characters of /dev/urandom on Linux and macOS), as their
 * installers do; anything shorter is not one of theirs.
 */
export const NEW_SECRET_MIN = 32;
export const NEW_SECRET_RE = /^[A-Za-z0-9_-]{32,128}$/;

/** Whether this heartbeat is told to rotate. Pure. */
export function rotationSignal(f: {
  authenticated: boolean;
  /** heartbeatMayAct(kind): the agent that reports for this computer, not a leftover. */
  mayAct: boolean;
  /** carriesLiveSample(dto): an agent's heartbeat, not an installer's check-in. */
  live: boolean;
  requested: boolean;
  /** What this heartbeat says the agent supports. */
  protocol: number | undefined;
  /** Signed plans delivered to this computer and not yet reported (ActionTarget DISPATCHED). */
  inFlight: number;
}): boolean {
  return f.authenticated && f.mayAct && f.live && f.requested
    && (f.protocol ?? 0) >= SECRET_ROTATION_PROTOCOL && f.inFlight === 0;
}

/**
 * Why a rotation cannot be asked for on this computer, or null. Pure.
 * `noSecret`: nothing is bound, so there is nothing to rotate (re-run the
 * installer from an enrolment link). `protocol`: the last heartbeat that may
 * act did not say it can rotate.
 */
export function rotationRefusal(n: { agentSecretHash: string | null; secretRotationProtocol: number | null } | null):
  { code: 'NO_DEVICE_SECRET' | 'AGENT_CANNOT_ROTATE'; message: string } | null {
  if (!n?.agentSecretHash) {
    return { code: 'NO_DEVICE_SECRET', message: 'This computer has no device secret to rotate. Re-run the installer from an enrolment link made for it.' };
  }
  if ((n.secretRotationProtocol ?? 0) < SECRET_ROTATION_PROTOCOL) {
    return { code: 'AGENT_CANNOT_ROTATE', message: 'This computer\'s agent cannot rotate its device secret. Update the agent (re-run its installer, or update the signed agent) and try again once it has reported.' };
  }
  return null;
}

// A computer's enrolment identity (0.215, §210, sec.agent-secret-rotation-approvals).
// Pure: the e2e suite and the invariant check read the same rules the
// enrolment, rotation and binding code apply.
//
// Signed plans, patch policies, automation schedules, restart windows and the
// signed agent's scan and result statements name a computer by its RustDesk
// ID and a digest (`deviceSecretSha256` in every signed document). Until 0.215
// that digest was always the SHA-256 of the computer's CURRENT device secret,
// so rotating the secret (0.201, §198) looked exactly like a re-enrolment:
// every standing approval skipped the computer until approved again.
//
// The digest is now the computer's ENROLMENT digest:
//
//   - the SHA-256 of the secret it was enrolled with, until a rotation that
//     carries the identity over; after one, the digest the computer held
//     before that rotation (which is the one every approval already names);
//   - kept on the server as RustdeskNode.enrolmentSecretSha256 (null: it is
//     agentSecretHash) and on the computer as heartbeat.dat's
//     `enrolmentSecretSha256` (absent: the digest of agentSecret).
//
// A rotation carries it only when both ends hold it: the signed agent said it
// honours it (agent-status.json `enrolmentIdentity`, reported by its
// heartbeat), and the heartbeat confirming the rotation asks to keep it. The
// server answers the confirm with a flag, never a value: the computer writes
// the digest of ITS OWN secret it is replacing, so no server, honest or not,
// can give one computer another's identity. Anything else that binds a new
// secret (a claim with a different secret, an accepted candidate) clears it,
// so a re-enrolled computer is a new identity and needs approving again,
// exactly as before. An agent that does not report the protocol never
// carries, and its identity stays the current secret's digest, as in 0.201.

/** What a signed agent that honours the enrolment identity reports as `agentEnrolmentIdentity`. */
export const ENROLMENT_IDENTITY_PROTOCOL = 1;

/** The digest every signed document names for this computer. */
export function bindingDigest(n: { agentSecretHash: string | null; enrolmentSecretSha256?: string | null } | null | undefined): string | null {
  if (!n?.agentSecretHash) return null;
  return n.enrolmentSecretSha256 ?? n.agentSecretHash;
}

/** The same, for a bound secret already checked present. */
export function identityDigest(agentSecretHash: string, enrolmentSecretSha256: string | null | undefined): string {
  return enrolmentSecretSha256 ?? agentSecretHash;
}

/** Whether this agent keeps its identity across a rotation. */
export function honoursEnrolmentIdentity(protocol: number | null | undefined): boolean {
  return (protocol ?? 0) >= ENROLMENT_IDENTITY_PROTOCOL;
}

/**
 * Whether a confirmed rotation carries the identity over: the signed agent
 * reported it honours it (from its heartbeat), and the confirm asked for it.
 */
export function rotationCarriesIdentity(f: { nodeProtocol: number | null | undefined; confirmAsked: number | null | undefined }): boolean {
  return honoursEnrolmentIdentity(f.nodeProtocol) && honoursEnrolmentIdentity(f.confirmAsked);
}

/** enrolmentSecretSha256 after a confirmed rotation from `current` (the digest being retired). */
export function enrolmentAfterRotation(n: { agentSecretHash: string; enrolmentSecretSha256: string | null }, carries: boolean): string | null {
  return carries ? (n.enrolmentSecretSha256 ?? n.agentSecretHash) : null;
}

/**
 * enrolmentSecretSha256 after a secret is bound by anything but a rotation
 * (a claim, an accepted candidate). The same secret again (an installer
 * re-run on the same computer) is the same enrolment; any other is a new one.
 */
export function enrolmentAfterBind(n: { agentSecretHash: string | null; enrolmentSecretSha256: string | null } | null, newHash: string): string | null {
  return n && n.agentSecretHash === newHash ? n.enrolmentSecretSha256 : null;
}

/**
 * The heartbeat's hold on a rotation while a signed plan is in flight (§198)
 * exists because the plan names the computer's digest and the agent would
 * refuse it under a new one. An agent that honours the enrolment identity
 * keeps that digest across the rotation, so nothing in flight is stranded
 * and the hold is not needed. Any other agent is still held.
 */
export function rotationHeldByPlans(heartbeatProtocol: number | null | undefined): boolean {
  return !honoursEnrolmentIdentity(heartbeatProtocol);
}

/**
 * 0.305.1 (linux.worker-identity-across-rotation): on Linux the signed plans
 * run in the management worker, not the sh agent whose heartbeat reports the
 * protocol. A worker that has polled and did not report it names itself by
 * the current secret's digest, so for that computer the heartbeat's report
 * is set aside: the rotation is neither carried nor let past the hold, as
 * before 0.305. No worker yet (none installed) leaves the report as it is.
 */
export function linuxHeartbeatIdentity(
  reported: number | null | undefined,
  worker: { linuxWorkerSeenAt: Date | null; linuxWorkerEnrolmentIdentity: number | null } | null,
): number | undefined {
  if (worker?.linuxWorkerSeenAt && !honoursEnrolmentIdentity(worker.linuxWorkerEnrolmentIdentity)) return undefined;
  return reported ?? undefined;
}

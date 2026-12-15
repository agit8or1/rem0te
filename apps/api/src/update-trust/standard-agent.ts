/**
 * 0.202 (§194, sec.standard-agent-portal-trust): the standard (legacy)
 * Windows agent is read-only until it is migrated to the signed agent. The
 * owner's decision of 2026-12-14.
 *
 * A standard agent cannot verify a signature. Whatever the portal hands it
 * to run is portal code as SYSTEM, and a portal that can change its RustDesk
 * password or re-run its installer controls it. So the portal hands it none
 * of that: it keeps reporting (heartbeat, inventory, monitoring, the
 * read-only collections and diagnostics), and the only thing that may still
 * run on it is the move to the signed agent.
 *
 * Pure: no Nest, no Prisma, no clock. update-trust.service.ts decides the
 * gate from the stored mode; enrollment.service.ts puts every heartbeat
 * answer to a standard agent through `standardAgentHandout` last.
 */

/**
 * What a heartbeat may hand an agent on this channel.
 *
 *   pass      everything (a signed agent; a standard agent only on a test
 *             database with the test switch, below);
 *   migrate   Signed only with portal migration: every standard agent is
 *             handed the migration to the signed agent, and nothing else;
 *   retired   a stored Legacy allowed was retired: a standard agent is
 *             handed only its own per-computer migration, if one was asked;
 *   withhold  nothing that runs code or changes the machine.
 */
export type HeartbeatGate = 'pass' | 'withhold' | 'migrate' | 'retired';

/**
 * The 0.193 behaviour, for the test suites that drive standard agents
 * through installs, rotations and updates: honoured only under
 * NODE_ENV=test, and only with LEGACY_AGENT_CODE_TEST=on exactly. Under it a
 * stored legacy_allowed is kept as chosen (never retired) and passes. The API
 * still refuses to set legacy_allowed; test databases write it directly
 * (scripts/lib/update-trust-legacy.mjs). Never set in production: the API
 * there does not run with NODE_ENV=test, so it is ignored.
 */
export function legacyCodeForTests(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === 'test' && env.LEGACY_AGENT_CODE_TEST === 'on';
}

export interface StandardGateFacts {
  mode: 'legacy_allowed' | 'signed_only';
  legacyPortalMigration: boolean;
  legacyRetired: boolean;
  signedAgentPublished: boolean;
  testSwitch: boolean;
}

/** The gate for a heartbeat that does not say signed. Never `pass` outside the test switch. */
export function standardAgentGate(f: StandardGateFacts): HeartbeatGate {
  if (f.testSwitch && f.mode === 'legacy_allowed') return 'pass';
  if (f.mode === 'signed_only' && f.legacyPortalMigration && f.signedAgentPublished) return 'migrate';
  if (f.legacyRetired) return 'retired';
  return 'withhold';
}

/** Whether a standard agent may be asked to run anything but its migration. */
export const standardAgentMayRunCode = (gate: HeartbeatGate): boolean => gate === 'pass';

export interface HandoutFlags {
  updateRustdesk: { targetVersion: string; nonce?: string } | null;
  reinstallAgent: { targetVersion: string; nonce?: string } | null;
  rotate: { password: string; sha256: string } | null;
}

/**
 * The last word on what a standard agent's heartbeat answer carries. Unless
 * the gate passes: no RustDesk update, no password rotation, and the
 * reinstall flag only as the migration to the signed agent (portal
 * migration's flag, or this computer's own open migration request, by its
 * nonce). A rollout's nonce, an automatic update or an operator's reinstall
 * is dropped.
 */
export function standardAgentHandout(gate: HeartbeatGate, out: HandoutFlags, migrationNonce: string | null): HandoutFlags {
  if (standardAgentMayRunCode(gate)) return out;
  const r = out.reinstallAgent;
  const isMigration = !!r && (
    (gate === 'migrate' && !r.nonce)
    || (migrationNonce !== null && r.nonce === migrationNonce && (gate === 'migrate' || gate === 'retired'))
  );
  return { updateRustdesk: null, reinstallAgent: isMigration ? r : null, rotate: null };
}

/** The refusal for a console request that only a standard agent able to run portal code could act on. */
export function standardAgentRefusal(what: string): { code: string; message: string } {
  return {
    code: 'STANDARD_AGENT_READ_ONLY',
    message: `${what} is not available for the standard agent: it cannot verify what the portal sends, so it is read-only until it is migrated to the signed agent. `
      + 'Migrate it from the device page (Agent → Upgrade to full agent), or locally with rem0te-agent.exe migrate.',
  };
}

// ── Work that can never reach a standard agent (0.210, §205) ────────────────

/**
 * 0.210 (§205, sec.standard-agent-undeliverable-staging): staging paths and
 * the views over staged work ask this before they stage or say "pending".
 *
 * Every kind of work below is withheld from a standard agent by
 * `standardAgentHandout` unless the gate passes, so staging it records a
 * dispatch that can never be delivered. One exception: an operator's
 * reinstall under portal migration (`migrate`) is delivered, as the
 * migration to the signed agent, which is what refuseOnStandardAgent already
 * allowed.
 */
export type StagedWorkKind = 'rotation' | 'rustdesk_update' | 'reinstall' | 'rollout';

export function standardWorkUndeliverable(gate: HeartbeatGate, kind: StagedWorkKind): boolean {
  if (standardAgentMayRunCode(gate)) return false;
  return !(kind === 'reinstall' && gate === 'migrate');
}

/** The reason code recorded on a skipped rollout job and returned per computer. */
export const NOT_DELIVERED_STANDARD = 'standard_agent_read_only';

/** The words for it, the same on every view. */
export const NOT_DELIVERED_STANDARD_TEXT =
  'Not delivered: standard agent, migrate to the signed agent. It cannot verify what the portal sends, so it is read-only '
  + 'and is handed no update, reinstall or password change until it is moved (Agent → Upgrade to full agent).';

/**
 * 0.293 (§300, cs.actions-r8-peer): P25's `action_schemas`, PROPOSED and NOT
 * AGREED by ClientSt0r, built behind P19's double opt-in.
 *
 * What a peer for which `actions_r8_v1` is active (this server's
 * CLIENTST0R_PROPOSED_FEATURES names it AND the peer's signed capabilities
 * list it) is told about each action in `features.actions`: a JSON Schema of
 * the parameters a proposal carries, the platforms, the oldest agent that runs
 * it, the most risk it can carry and the approvals that risk needs, how it is
 * undone and whether a repeat is harmless. Served only: nothing here decides
 * whether a proposal is accepted, approved or run. The approval signer,
 * rem0te's scope rules and the agent's own catalog decide that, as for any
 * proposal.
 *
 * Pure: zod, the catalog and the contract only.
 */
import { z } from 'zod';
import { APPROVALS_REQUIRED, catalogEntry, LINUX_REBOOT, LINUX_SERVICES_RESTART, type CatalogAction, type Risk } from '../actions/catalog';
import { ActionSchemaEntry } from './contract';

export type ActionSchema = z.infer<typeof ActionSchemaEntry>;

/**
 * linux.reboot@1's signed parameters (grace, kernel, required units) come
 * from the customer's Linux reboot policy and the computer's latest signed
 * scan, never from the requester. A peer proposes only the basis; the reboot
 * workflow (LinuxRebootService.requestReboot) decides the rest, as it does
 * for a person, never over logged-in users and never past the policy's
 * limits. Every other proposable action is proposed with its catalog
 * parameters.
 */
export const LinuxRebootProposalParams = z.object({ basis: z.enum(['required', 'authorized']) }).strict();

const PROPOSAL_PARAMS: Record<string, z.ZodType<Record<string, unknown>>> = {
  [`${LINUX_REBOOT.id}@${LINUX_REBOOT.version}`]: LinuxRebootProposalParams,
};

/** The parameters a ClientSt0r proposal for this action carries. */
export const proposalParamsOf = (a: CatalogAction): z.ZodType<Record<string, unknown>> => PROPOSAL_PARAMS[`${a.id}@${a.version}`] ?? a.params;

/**
 * Whether a stored plan's parameters are what this proposal asked for (the
 * idempotency check): the same object, except where the workflow derives the
 * signed parameters itself (linux.reboot: the basis; linux.services.restart:
 * the same units, which the workflow sorts).
 */
export function storedMatchesProposal(a: CatalogAction, stored: unknown, proposed: Record<string, unknown>, canonical: (v: unknown) => string): boolean {
  const s = (stored ?? {}) as Record<string, unknown>;
  if (a.id === LINUX_REBOOT.id) return Object.keys(proposed).length === 1 && s.basis === proposed.basis;
  if (a.id === LINUX_SERVICES_RESTART.id) {
    const sorted = (v: unknown) => (Array.isArray(v) ? [...v].map(String).sort() : null);
    return Object.keys(proposed).length === 1 && canonical(sorted(s.units)) === canonical(sorted(proposed.units));
  }
  return canonical(stored) === canonical(proposed);
}

/** The agent build that first runs each proposable action. */
const MIN_AGENT: Record<string, string> = {
  'windows.service.start@1': '0.26.0',
  'windows.service.restart@1': '0.32.0',
  'windows.reboot.schedule@1': '0.32.0',
  'windows.reboot.cancel@1': '0.32.0',
  'windows.disk.cleanup@1': '0.293.0',
  // The Linux management worker's version.
  'linux.services.restart@1': '0.261.0',
  'linux.reboot@1': '0.261.0',
};

/** The most risk an action can carry: a workstation or a server, one computer. */
function worstRisk(a: CatalogAction): Risk {
  return [[{ deviceClass: 'WORKSTATION' }], [{ deviceClass: 'SERVER' }]].some((t) => a.risk(t) === 'high') ? 'high' : 'low';
}

let cache: Map<string, ActionSchema | null> | null = null;

function entryFor(key: string): ActionSchema | null {
  const [id, v] = key.split('@');
  const a = catalogEntry(id, Number(v));
  const minAgent = MIN_AGENT[key];
  if (!a || !minAgent) return null;
  const json = z.toJSONSchema(proposalParamsOf(a), { io: 'input', unrepresentable: 'any' }) as Record<string, unknown>;
  const risk = worstRisk(a);
  return ActionSchemaEntry.parse({
    id: a.id,
    version: a.version,
    params_schema: json,
    platforms: [a.platform === 'linux' ? 'linux' : 'windows'],
    min_agent: minAgent,
    risk,
    approvals: APPROVALS_REQUIRED[risk],
    // P25's words: nothing rem0te runs undoes an action by itself; an inverse is another proposal a person makes.
    rollback: a.rollback.kind === 'inverse' ? 'manual' : 'none',
    repeat_safe: a.repeat.safe,
  });
}

/** One entry per "id@version" given, in that order; an action this module does not describe is left out. */
export function actionSchemas(keys: readonly string[]): ActionSchema[] {
  cache ??= new Map();
  const out: ActionSchema[] = [];
  for (const k of keys) {
    if (!cache.has(k)) cache.set(k, entryFor(k));
    const e = cache.get(k);
    if (e) out.push(e);
  }
  return out;
}

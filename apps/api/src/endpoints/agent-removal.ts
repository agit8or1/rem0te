import type { PrismaService } from '../prisma/prisma.service';

/**
 * 0.244 (§240, dm.agent-removed-on-device-page): "the agent was removed at
 * this computer", for the device page and the device list.
 *
 * Read from the audit log, never stored beside it. 0.240's
 * `POST /enrollment/agent-removed` writes one AGENT_REMOVED_AT_DEVICE row and
 * nothing else (§236: the computer's own report changes nothing in its
 * record), and the row lands or the report is refused (logOrFail). So the
 * marker is exactly the audit evidence: it cannot say "removed" without the
 * row, nor miss a row that landed.
 *
 * A re-enrolment clears it. The removal deletes the device secret at the
 * computer (C:\ProgramData\Rem0te), so every way back binds a new one and
 * moves RustdeskNode.agentSecretSetAt: a claim token or the device page's
 * reinstall link (EnrollmentService.claimWithConsumedToken), a deployment
 * key, or an accepted device secret (EndpointsService.acceptDeviceSecret).
 * A removal reported before the current secret was bound is about an
 * enrolment that has since been replaced, and is not shown. The report itself
 * needs the then-current secret, so it is always later than that binding.
 */
export interface AgentRemoval {
  /** When the server recorded the computer's report. */
  at: Date;
  /** The Windows account that ran the removal, as the computer reported it (inert charset, 64 characters). */
  operator: string | null;
  /** 'kept' or 'removed': what the administrator chose for RustDesk. */
  rustdesk: string | null;
  /** 0.250 (§251): the approved action the removal ran for, when the console asked for it; null for the command at the computer. */
  jobId: string | null;
}

export async function agentRemovalsOf(prisma: PrismaService, endpointIds: string[]): Promise<Map<string, AgentRemoval>> {
  const out = new Map<string, AgentRemoval>();
  if (!endpointIds.length) return out;
  const rows = await prisma.$queryRaw<{ id: string; at: Date; operator: string | null; rustdesk: string | null; jobId: string | null }[]>`
    SELECT DISTINCT ON (a."resourceId") a."resourceId" AS id, a."createdAt" AS at,
           a.metadata->>'operator' AS operator, a.metadata->>'rustdesk' AS rustdesk, a.metadata->>'jobId' AS "jobId"
      FROM "ActivityLog" a
      LEFT JOIN "RustdeskNode" rn ON rn."endpointId" = a."resourceId"
     WHERE a.action = 'AGENT_REMOVED_AT_DEVICE' AND a.resource = 'endpoint'
       AND a."resourceId" = ANY(${endpointIds}::text[])
       AND (rn."agentSecretSetAt" IS NULL OR a."createdAt" > rn."agentSecretSetAt")
     ORDER BY a."resourceId", a."createdAt" DESC`;
  for (const r of rows) out.set(r.id, { at: r.at, operator: r.operator, rustdesk: r.rustdesk, jobId: r.jobId && /^[a-f0-9]{32}$/.test(r.jobId) ? r.jobId : null });
  return out;
}

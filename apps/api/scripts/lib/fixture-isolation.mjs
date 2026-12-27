// These switches belong to the scratch API, never to the caller.
export function networkFixtureEnv(source) {
  const env = { ...source };
  // Clearing a switch can turn its default back on. In particular, the
  // WinGet sweep would populate the next suite's database after 30 seconds.
  for (const key of Object.keys(env)) if (key.endsWith('_SWEEP')) env[key] = 'off';
  env.WINGET_INDEX_SWEEP = 'off';
  env.MONITOR_SWEEP = 'on';
  delete env.NETWORK_MONITOR_SWEEP; // exercise the normal network tick
  delete env.INTEGRATION_PEERS_FILE;
  delete env.MSA_GRANTS;
  return env;
}

// Replay this fixture's five events in order. The portal uses completedAt
// to select the newest read, so giving every read the same time is ambiguous.
export async function ageAppControlHistory(db, endpointId, { baseline, firstJob, firstRead, repeatJob, repeatRead }, now) {
  const ids = [baseline, firstJob, firstRead, repeatJob, repeatRead];
  if (!endpointId || ids.some((id) => !id) || new Set(ids).size !== ids.length) throw new Error('Incomplete audit history');
  const start = now - 15 * 86_400_000;
  await db.$transaction(async (tx) => {
    for (const [index, id] of ids.entries()) {
      const at = new Date(start + index * 60_000);
      const result = index === 1 || index === 3
        ? await tx.actionTarget.updateMany({
            where: { endpointId, jobId: id, job: { actionId: 'windows.applocker.apply' }, status: 'SUCCEEDED' },
            data: { createdAt: at, resultAt: at },
          })
        : await tx.diagnosticRun.updateMany({
            where: { endpointId, id, key: 'app_control_audit', status: 'COMPLETED' },
            data: { completedAt: at },
          });
      if (result.count !== 1) throw new Error('Expected exactly one audit fixture row');
    }
  });
}

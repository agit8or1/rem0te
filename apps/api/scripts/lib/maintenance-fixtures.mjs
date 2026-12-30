// The current simulator has no compatibility tag. Disk cleanup was added in 0.293.
export function supportsDiskFixture(tag) {
  if (tag === '') return true;
  const match = /^v(\d+)\.(\d+)\.(\d+)$/.exec(tag);
  if (!match) throw new Error('Invalid compatibility agent tag');
  return Number(match[1]) > 0 || Number(match[2]) >= 293;
}

export function refusedDisk(result) {
  return result?.outcome === 'refused' && result.reason === 'unknown_action';
}

// The scheduler persists a claim before it records the dispatcher's result.
export function installSettled(run) {
  return !!run && run.status !== 'waiting' && run.status !== 'dispatched' && run.code !== 'dispatching';
}

// record() persists lastProposal before writing the corresponding audit entry.
export function canaryRefusalAudit(until, audits, policyId, deploymentId) {
  return until('canary refusal audit', async () => {
    const rows = await audits('PATCH_POLICY_REFUSED', policyId);
    return rows.find(({ metadata }) => metadata?.code === 'canary_deferred'
      && metadata.deploymentId === deploymentId && metadata.ring === 0);
  }, 10_000);
}

// The worker marks the event withheld before the separate audit write commits.
// Wait for the first matching row, never for its contents to become acceptable.
export function withheldAudit(waitFor, activityLog, id) {
  return waitFor(() => activityLog.findFirst({
    where: { action: 'INTEGRATION_EVENT_WITHHELD', resourceId: id },
    select: { metadata: true },
  }), 10_000);
}

export function movedDeviceAuditOK(row, peerId) {
  const meta = row?.metadata;
  return meta?.reason === 'DEVICE_MOVED' && meta.kind === 'integrationEvent'
    && meta.peerId === peerId && Object.keys(meta).length === 3;
}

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

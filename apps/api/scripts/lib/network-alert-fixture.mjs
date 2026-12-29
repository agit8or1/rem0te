// NetworkMonitorsService.record writes lastCheckedAt before raising, updating
// or resolving the alert. Wait only when the probe requires a transition.
export async function settleNetworkAlert(row, openAlert, waitFor, ms = 20_000) {
  if (row.lastStatus === 'down' && row.consecutiveFailures >= row.failuresBeforeAlert) {
    const at = row.lastCheckedAt.getTime();
    const raised = await waitFor(async () => {
      const alert = await openAlert(row.id);
      return alert && alert.lastSeenAt.getTime() >= at;
    }, ms);
    if (!raised) throw new Error('No open network alert reflecting the completed probe');
  } else if (row.lastStatus === 'up' && row.consecutiveOk >= 2) {
    const cleared = await waitFor(async () => !(await openAlert(row.id)), ms);
    if (!cleared) throw new Error('Network alert still open after recovery');
  }
}

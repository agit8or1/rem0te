'use client';

import { useQuery } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { STATE_TONE, epssText, feedsLine, type DeviceView } from '@/lib/vulnerabilities';
import { ago } from './device-model';

/**
 * The device's Vulnerabilities (0.125, sec.vulnerabilities, §118): the CVEs
 * named by updates Windows Update still offers it, ranked by the server
 * (KEV, then EPSS, when a feed is on). Display only, from
 * GET /endpoints/:id/security-vulnerabilities (computers:view).
 *
 * Unknown is never "none": a stale scan's CVEs are shown as unconfirmed, and
 * an agent older than 0.118 or a computer never scanned says why it is
 * unknown with nothing listed.
 */
export function DeviceVulnerabilitiesCard({ endpointId }: { endpointId: string }) {
  const q = useQuery<DeviceView>({
    queryKey: ['endpoint-security-vulnerabilities', endpointId],
    queryFn: () => endpointsApi.securityVulnerabilities(endpointId).then((r) => r.data?.data),
  });
  const d = q.data;
  return (
    <Card data-testid="device-vulnerabilities">
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          Vulnerabilities
          {d && <StatusBadge tone={STATE_TONE[d.state]} label={d.stateLabel} data-testid="device-vulnerabilities-state" data-state={d.state} />}
        </CardTitle>
        <p className="text-xs text-muted-foreground">CVEs named by updates Windows Update still offers this device. Not a vulnerability scan: other CVEs and third-party software are not seen.</p>
      </CardHeader>
      <CardContent className="space-y-3">
        {q.isError && <p className="text-sm text-destructive">Could not load the vulnerabilities for this device.</p>}
        {!d && !q.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
        {d && (
          <>
            {d.state === 'not_applicable' && <p className="text-sm text-muted-foreground">Vulnerabilities are read from Windows Update, so only Windows devices are assessed.</p>}
            {d.state === 'unknown' && <p className="text-sm text-muted-foreground">Unknown: {d.reasonLabel}{d.cves.length ? ' The CVEs below are from that last scan and are unconfirmed.' : ''}</p>}
            {d.state === 'none_reported' && <p className="text-sm text-muted-foreground">None of the {d.pendingUpdates} pending update{d.pendingUpdates === 1 ? '' : 's'} in the last scan ({ago(d.scannedAt)}) names a CVE. This is not a statement that the device has no vulnerabilities.</p>}
            {d.state === 'exposed' && <p className="text-sm text-muted-foreground">{d.cves.length} CVE{d.cves.length === 1 ? '' : 's'} from the scan {ago(d.scannedAt)}. Installing the listed update removes the exposure at the next scan.</p>}
            {d.cves.length > 0 && (
              <ul className="divide-y rounded-md border text-sm" aria-label="CVEs on this device">
                {d.cves.map((c) => (
                  <li key={c.cve} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2" data-cve={c.cve}>
                    <span className="font-mono font-medium">{c.cve}</span>
                    {!d.counted && <StatusBadge tone="unknown" label="Unconfirmed" />}
                    {c.kev && <StatusBadge tone="critical" label={`Known exploited${c.kev.ransomware ? ', ransomware' : ''}`} />}
                    {c.epss && <span className="text-xs text-muted-foreground">EPSS {epssText(c.epss)}</span>}
                    <span className="text-xs text-muted-foreground">{c.updates.map((u) => u.kb ?? u.title).join(', ')}</span>
                  </li>
                ))}
              </ul>
            )}
            <p className="text-xs text-muted-foreground">{feedsLine(d.feeds)}</p>
          </>
        )}
      </CardContent>
    </Card>
  );
}

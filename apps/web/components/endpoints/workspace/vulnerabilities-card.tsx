'use client';

import * as React from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { BUILD_TONE, STATE_TONE, cvssText, epssText, feedsLine, heldText, type DeviceView } from '@/lib/vulnerabilities';
import { VulnAcceptDialog, type ExceptableExposure } from '@/components/security/vuln-accept-dialog';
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
 *
 * 0.143 (§135): the build match against the Microsoft Security Update
 * Guide, labelled as one and apart from Windows Update's state; CVSS from
 * the NVD; and accepted risks, shown beside the exposure (never instead of
 * it), granted only where the server says canExcept.
 */
export function DeviceVulnerabilitiesCard({ endpointId, deviceName, groups }: { endpointId: string; deviceName?: string; groups?: { id: string; name: string }[] }) {
  const qc = useQueryClient();
  const [accepting, setAccepting] = React.useState<ExceptableExposure | null>(null);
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
        <p className="text-xs text-muted-foreground">CVEs named by updates Windows Update still offers this device. Not a vulnerability scan: other CVEs are not seen, and third-party software is looked up apart, below.</p>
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
            {d.build.state !== 'not_applicable' && (
              <p className="text-sm text-muted-foreground" data-testid="device-vulnerabilities-build" data-state={d.build.state}>
                <StatusBadge tone={BUILD_TONE[d.build.state]} label={d.build.state === 'matched' ? 'Build match' : `Build: ${d.build.stateLabel}`} />{' '}
                {d.build.state === 'matched' && `Windows ${d.build.build}.${d.build.revision} is below the build the Microsoft Security Update Guide says fixes the CVEs marked "build match" below.`}
                {d.build.state === 'no_match' && `Windows ${d.build.build}.${d.build.revision}: the stored Security Update Guide months list no fix this build is missing.`}
                {d.build.state === 'unknown' && d.build.reasonLabel}
              </p>
            )}
            {d.cves.length > 0 && (
              <ul className="divide-y rounded-md border text-sm" aria-label="CVEs on this device">
                {d.cves.map((c) => (
                  <li key={c.cve} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2" data-cve={c.cve}>
                    <span className="font-mono font-medium">{c.cve}</span>
                    {!d.counted && <StatusBadge tone="unknown" label="Unconfirmed" />}
                    {c.kev && <StatusBadge tone="critical" label={`Known exploited${c.kev.ransomware ? ', ransomware' : ''}`} />}
                    {c.buildMatch && <StatusBadge tone="warning" label={`Build match (fixed in ${d.build.build}.${c.buildMatch.fixedRevision})`} />}
                    {c.epss && <span className="text-xs text-muted-foreground">EPSS {epssText(c.epss)}</span>}
                    {c.cvss && <span className="text-xs text-muted-foreground">CVSS {cvssText(c.cvss)}</span>}
                    <span className="text-xs text-muted-foreground">{[...c.updates.map((u) => u.kb ?? u.title), ...(c.buildMatch?.kb && !c.windowsUpdate ? [c.buildMatch.kb] : [])].join(', ')}</span>
                    {c.exception && <StatusBadge tone="info" label={heldText(c.exception)} data-testid="device-vulnerability-accepted" />}
                    {!c.exception && d.canExcept && ((d.counted && c.windowsUpdate) || !!c.buildMatch) && (
                      <Button size="sm" variant="outline" className="h-7 px-2 text-xs" data-testid="device-vulnerability-accept"
                        onClick={() => setAccepting({ endpointId, device: deviceName ?? 'this device', cve: c.cve, source: d.counted && c.windowsUpdate ? 'windows_update' : 'build_match', kev: c.kev ? 'listed' : d.feeds.some((f) => f.feed === 'kev' && f.enabled && f.state === 'fresh') ? 'not_listed' : 'unknown', canWiden: d.canWiden })}>
                        Accept risk
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
            <p className="text-xs text-muted-foreground">{feedsLine(d.feeds)}</p>
          </>
        )}
        <VulnAcceptDialog exposure={accepting} groups={groups} onClose={() => setAccepting(null)}
          onDone={() => { setAccepting(null); qc.invalidateQueries({ queryKey: ['endpoint-security-vulnerabilities', endpointId] }); }} />
      </CardContent>
    </Card>
  );
}

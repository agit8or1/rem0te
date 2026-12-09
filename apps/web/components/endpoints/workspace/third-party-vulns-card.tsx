'use client';

import { useQuery } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { APP_STATE_TONE, cveCountText, deviceLine, distroCvesText, productText, skippedText, type DeviceThirdParty } from '@/lib/vuln-third-party';

/**
 * Third-party applications: possible CVEs (0.148, sec.vuln-third-party,
 * §140). Display only, from GET
 * /endpoints/:id/security-vulnerabilities/third-party (computers:view).
 *
 * Every match is labelled "possible": the product was guessed from the
 * program's name, publisher and version. It is shown apart from the Windows
 * Update card above and never counted as exposed. Unknown says why, and
 * "no possible match found" says it is not a statement that nothing is
 * vulnerable.
 *
 * 0.157 (sec.vuln-third-party-backports, §149): on a Linux computer, each
 * match says what the distribution's own advisories say about the installed
 * package: CVEs fixed in that version are withdrawn and listed as "Fixed by
 * the distribution" with their advisory, CVEs it says affect that version
 * stay possible. Why the distribution was not asked (off, stale, another
 * release) is said in words.
 */
export function ThirdPartyVulnerabilitiesCard({ endpointId }: { endpointId: string }) {
  const q = useQuery<DeviceThirdParty>({
    queryKey: ['endpoint-third-party-vulnerabilities', endpointId],
    queryFn: () => endpointsApi.thirdPartyVulnerabilities(endpointId).then((r) => r.data?.data),
  });
  const d = q.data;
  const skipped = d ? skippedText(d.skipped) : null;
  return (
    <Card data-testid="device-third-party">
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          Third-party applications: possible CVEs
          {d && <StatusBadge tone={APP_STATE_TONE[d.state]} label={d.stateLabel} data-testid="device-third-party-state" data-state={d.state} data-reason={d.reason ?? ''} />}
        </CardTitle>
        <p className="text-xs text-muted-foreground">CVEs the NVD lists for products guessed from the installed programs&apos; names and versions. A lead to check, not a confirmed vulnerability; never counted as exposed.</p>
      </CardHeader>
      <CardContent className="space-y-2">
        {q.isError && <p className="text-sm text-destructive">Could not load third-party application matches for this device.</p>}
        {!d && !q.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
        {d && (
          <>
            <p className="text-sm text-muted-foreground" data-testid="device-third-party-line">{deviceLine(d)}</p>
            {d.unconfirmed > 0 && <p className="text-sm text-muted-foreground">The {d.unconfirmed} product{d.unconfirmed === 1 ? '' : 's'} below {d.unconfirmed === 1 ? 'is' : 'are'} from that stale inventory and unconfirmed.</p>}
            {d.matches.length > 0 && (
              <ul className="divide-y rounded-md border text-sm" aria-label="Possible third-party CVEs on this device">
                {d.matches.map((m) => (
                  <li key={`${m.vendor}:${m.product}:${m.version}`} className="space-y-1 px-3 py-2" data-testid="device-third-party-match" data-product={m.product}>
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <span className="font-medium">{m.names.join(' · ')}</span>
                      <StatusBadge tone={d.state === 'possible' ? 'warning' : 'unknown'} label={d.state === 'possible' ? 'Possible' : 'Unconfirmed'} />
                      <span className="text-xs text-muted-foreground">looked up as {productText(m)}; {cveCountText(m.cveCount, m.truncated)}</span>
                    </div>
                    <p className="font-mono text-xs">{m.cves.join(', ')}{m.cveCount > m.cves.length ? `, and ${m.cveCount - m.cves.length} more` : ''}</p>
                    {m.distroAffected && m.distroAffected.length > 0 && <p className="text-xs text-muted-foreground" data-testid="device-third-party-distro-affected">The distribution says these affect {m.package?.version ?? 'the installed version'} (still possible): {distroCvesText(m.distroAffected)}</p>}
                    {m.distroFixed && m.distroFixed.length > 0 && <p className="text-xs text-muted-foreground" data-testid="device-third-party-distro-fixed">Fixed by the distribution in {m.package?.version ?? 'the installed version'}, so not counted: {distroCvesText(m.distroFixed)}</p>}
                  </li>
                ))}
              </ul>
            )}
            {d.withdrawn && d.withdrawn.length > 0 && (
              <div className="space-y-1" data-testid="device-third-party-withdrawn">
                <p className="text-sm font-medium">Fixed by the distribution</p>
                <ul className="divide-y rounded-md border text-sm" aria-label="Third-party matches the distribution fixed on this device">
                  {d.withdrawn.map((m) => (
                    <li key={`${m.vendor}:${m.product}:${m.version}`} className="space-y-1 px-3 py-2" data-product={m.product}>
                      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                        <span className="font-medium">{m.names.join(' · ')}</span>
                        <StatusBadge tone="info" label="Fixed by the distribution" />
                        <span className="text-xs text-muted-foreground">installed {m.package?.version ?? m.version}</span>
                      </div>
                      <p className="font-mono text-xs">{distroCvesText(m.distroFixed ?? [])}</p>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {d.distro && d.distro.state !== 'not_linux' && <p className="text-xs text-muted-foreground" data-testid="device-third-party-distro" data-state={d.distro.state}>{d.distro.label}</p>}
            {skipped && <p className="text-xs text-muted-foreground">{skipped}</p>}
          </>
        )}
      </CardContent>
    </Card>
  );
}

'use client';

/**
 * 0.172 (§162): install detection. Opt-in, off by default, a Platform
 * Admin's switch. It matches a closed, versioned signature list against data
 * the server already holds (the installed-software list, the newest process
 * snapshot, software change history) and shows suggestions. No AI provider
 * is called, nothing new is collected, and nothing is run, removed or
 * changed on a device.
 */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2 } from 'lucide-react';
import { installDetectApi } from '@/lib/api-client';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';
import { apiError } from '@/components/security-controls/shared';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { formatDate } from '@/lib/utils';
import { INSTALL_CATEGORY_WORDS, INSTALL_SOURCE_WORDS, type InstallObservations, type InstallSettings } from '@/lib/install-detect';

export function InstallDetectSettingsCard() {
  const qc = useQueryClient();
  const askOn = useAsks('ai.installdetect');
  const [msg, setMsg] = useState<string | null>(null);
  const { data, error } = useQuery({ queryKey: ['install-detect-settings'], queryFn: () => installDetectApi.settings().then((r) => r.data.data as InstallSettings), retry: false });
  const set = useMutation({
    mutationFn: (enabled: boolean) => installDetectApi.set(enabled).then((r) => r.data.data as InstallSettings),
    onSuccess: (r) => { qc.setQueryData(['install-detect-settings'], r); setMsg(r.enabled ? 'Install detection is on.' : 'Install detection is off.'); },
    onError: (e) => setMsg(apiError(e).message),
  });
  return (
    <Card data-testid="install-detect-settings">
      <CardHeader><CardTitle className="flex items-center gap-2 text-sm">Install detection {data && <StatusBadge tone={data.enabled ? 'success' : 'neutral'} label={data.enabled ? 'On' : 'Off'} />}</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          Points out installers, package managers, Windows servicing and remote-access tools seen in what devices already report: the installed-software list, the newest process snapshot and software change history. It is a fixed list of signatures, not a model: no AI provider is asked, nothing new is collected, and nothing is run, removed or blocked. Each finding is a suggestion for a person to look at.
        </p>
        {error ? <p className="text-muted-foreground">{apiError(error).message}</p> : null}
        {data && (
          <>
            <p className="text-xs text-muted-foreground">Signature list version {data.signaturesVersion}: {data.signatures.map((s) => s.label).join(', ')}.</p>
            {data.updatedAt && <p className="text-xs text-muted-foreground">Last changed {formatDate(data.updatedAt)}.</p>}
            <Button size="sm" variant={data.enabled ? 'outline' : 'default'} disabled={set.isPending} onClick={() => set.mutate(!data.enabled)} data-testid="install-detect-toggle">
              {set.isPending && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}
              {data.enabled ? 'Switch off' : `Switch on${reauthSuffix(askOn)}`}
            </Button>
          </>
        )}
        {msg && <p className="text-xs" role="status">{msg}</p>}
      </CardContent>
    </Card>
  );
}

/** A device's observations. Drawn only when the server says detection is on: off, there is nothing to show. */
export function InstallObservationsCard({ endpointId }: { endpointId: string }) {
  const { data } = useQuery({
    queryKey: ['install-observations', endpointId],
    queryFn: () => installDetectApi.device(endpointId).then((r) => r.data.data as InstallObservations),
    retry: false,
  });
  if (!data || !data.enabled) return null;
  return (
    <Card data-testid="install-observations">
      <CardHeader><CardTitle className="text-sm">Install activity (suggestions)</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-xs">
        <p className="text-muted-foreground">
          Matched against signature list version {data.signaturesVersion}. Process snapshot: {data.evidence.processSnapshotAt ? formatDate(data.evidence.processSnapshotAt) : 'none'}; software list: {data.evidence.inventoryAt ? formatDate(data.evidence.inventoryAt) : 'none'}; changes over the last {data.evidence.changeWindowDays} days. Nothing here was done to the device.
        </p>
        {data.observations.length === 0 ? <p data-testid="install-observations-none">Nothing on the list was seen in what this device reported. That is not proof nothing was installed.</p> : (
          <ul className="space-y-2">
            {data.observations.map((o) => (
              <li key={`${o.signatureId}-${o.source}`} className="rounded-md border p-2" data-testid="install-observation" data-signature={o.signatureId}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{o.label}</span>
                  <StatusBadge tone={o.current ? 'info' : 'neutral'} label={o.current ? 'Recent' : 'Older'} />
                  <span className="text-muted-foreground">{INSTALL_CATEGORY_WORDS[o.category] ?? o.category} · {INSTALL_SOURCE_WORDS[o.source] ?? o.source}{o.seenAt ? ` · ${formatDate(o.seenAt)}` : ''}</span>
                </div>
                <p className="mt-1">{o.suggestion}</p>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

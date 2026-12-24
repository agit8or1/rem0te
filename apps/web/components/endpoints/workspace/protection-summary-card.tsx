'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { endpointsApi, securityControlsApi } from '@/lib/api-client';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { CardHeading } from '@/components/endpoints/card-heading';
import { Row } from '@/components/endpoints/endpoint-specs';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';

/**
 * Backup and protection (0.286, §293, dm.device-protection-summary), on the
 * device's Overview: one object for both, read from the server's own
 * verdicts — the Security & Compliance Center's findings (a stale finding is
 * unknown, unknown is never pass) and the backup asset state (a successful
 * backup is never a verified restore). Read-only.
 *
 * Under it, for a Platform Admin only, the device class the computer's own
 * reports point to (dm.device-class-suggest). It is never applied on its own:
 * Apply asks with useConfirm, and the server recomputes the suggestion and
 * applies it through the same audited path as a class chosen by hand.
 */

type P17 = 'pass' | 'fail' | 'unknown' | 'not_applicable';
interface ProtectionView {
  assessed: boolean;
  protection: {
    av: P17; encryption: P17; firewall: P17; observed_at: string | null; av_product: string | null;
    signatures: P17; secure_boot: P17; tpm: P17; missing_security_updates: number | null; patch_scan_at: string | null;
    containment: { paused: boolean; kinds: string[]; scope: string | null };
  };
  backup: null | {
    verdict: 'never' | 'ok' | 'stale' | 'failing' | 'running' | 'unknown'; last_success_at: string | null; provider_kind: string | null;
    observed_at: string | null; linked: number; restore: string; restore_verified_at: string | null;
  };
  backup_hidden: string | null;
}
interface SuggestionView {
  current: string;
  suggestion: { deviceClass: string; basis: string[]; virtual: boolean } | null;
  mayAccept: boolean;
}

const P17_WORD: Record<P17, { tone: Tone; label: string }> = {
  pass: { tone: 'success', label: 'Passing' }, fail: { tone: 'critical', label: 'Failing' },
  unknown: { tone: 'unknown', label: 'Unknown' }, not_applicable: { tone: 'neutral', label: 'Not applicable' },
};
const BACKUP_WORD: Record<string, { tone: Tone; label: string }> = {
  ok: { tone: 'success', label: 'Backed up' }, running: { tone: 'pending', label: 'Backup running' }, stale: { tone: 'warning', label: 'Backup stale' },
  failing: { tone: 'critical', label: 'Last backup failed' }, never: { tone: 'warning', label: 'No successful backup' }, unknown: { tone: 'unknown', label: 'Unknown: no linked backup' },
};
const RESTORE_WORD: Record<string, string> = {
  verified: 'Restore verified by a drill', never_tested: 'Restore never tested', failed: 'Last restore drill failed',
  simulated_only: 'Only simulated drills (not verified)', unknown: 'Unknown',
};
const CLASS_WORD: Record<string, string> = {
  UNKNOWN: 'Unknown', WORKSTATION: 'Workstation', SERVER: 'Server', DOMAIN_CONTROLLER: 'Domain controller',
  HYPERVISOR: 'Hypervisor', BACKUP_SERVER: 'Backup server', RMM_HOST: 'RMM host',
};

const P17Badge = ({ s }: { s: P17 }) => <StatusBadge tone={P17_WORD[s].tone} label={P17_WORD[s].label} />;

export function ProtectionSummaryCard({ endpointId }: { endpointId: string }) {
  const { data, isLoading, isError } = useQuery<ProtectionView>({
    queryKey: ['protection-summary', endpointId],
    queryFn: () => endpointsApi.protectionSummary(endpointId).then((r) => r.data?.data),
  });
  const p = data?.protection;
  const b = data?.backup;
  return (
    <Card data-testid="protection-summary">
      <CardHeading title="Backup and protection" icon={ShieldCheck} />
      <CardContent className="space-y-2.5 text-sm">
        {isLoading ? <p className="text-muted-foreground">Loading…</p> : isError || !p ? <p className="text-muted-foreground">Could not read this device&apos;s protection summary.</p> : (
          <>
            <Row label="Antivirus"><span className="flex flex-wrap items-center justify-end gap-2">{p.av_product && <span className="text-xs text-muted-foreground">{p.av_product}</span>}<P17Badge s={p.av} /></span></Row>
            <Row label="Signatures current"><P17Badge s={p.signatures} /></Row>
            <Row label="Firewall"><P17Badge s={p.firewall} /></Row>
            <Row label="Disk encryption"><P17Badge s={p.encryption} /></Row>
            <Row label="Secure Boot"><P17Badge s={p.secure_boot} /></Row>
            <Row label="TPM"><P17Badge s={p.tpm} /></Row>
            <Row label="Missing security updates">
              <span data-testid="protection-missing-updates">{p.missing_security_updates === null ? 'Unknown (no fresh update scan)' : String(p.missing_security_updates)}</span>
            </Row>
            <Row label="Containment">
              {p.containment.paused
                ? <StatusBadge tone="warning" label={`Paused: ${p.containment.kinds.join(', ')}`} />
                : <StatusBadge tone="neutral" label="No pause" />}
            </Row>
            <p className="text-xs text-muted-foreground">
              {p.observed_at ? `Oldest evidence read ${formatDate(p.observed_at)}.` : 'No current security evidence.'}
              {!data.assessed && ' This platform is not assessed by the Security & Compliance Center.'}
            </p>
            <div className="border-t pt-2.5" data-testid="protection-backup">
              {b ? (
                <>
                  <Row label="Backup"><StatusBadge tone={BACKUP_WORD[b.verdict]?.tone ?? 'unknown'} label={BACKUP_WORD[b.verdict]?.label ?? b.verdict} /></Row>
                  {b.linked > 0 && <Row label="Last success">{b.last_success_at ? formatDate(b.last_success_at) : '—'}</Row>}
                  {b.linked > 0 && <Row label="Restore"><span data-testid="protection-restore">{RESTORE_WORD[b.restore] ?? b.restore}</span></Row>}
                  {b.linked > 0 && <Row label="Provider">{b.provider_kind ?? '—'}{b.observed_at ? ` · reported ${formatDate(b.observed_at)}` : ' · not reported yet'}</Row>}
                </>
              ) : <p className="text-xs text-muted-foreground">{data.backup_hidden}</p>}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

/** Platform Admin only (the page decides): the suggested device class, with Apply behind a confirmation. */
export function DeviceClassSuggestion({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const { data } = useQuery<SuggestionView>({
    queryKey: ['device-class-suggestion', endpointId],
    queryFn: () => endpointsApi.deviceClassSuggestion(endpointId).then((r) => r.data?.data),
  });
  const apply = useMutation({
    mutationFn: (deviceClass: string) => securityControlsApi.acceptDeviceClassSuggestion(endpointId, deviceClass),
    onSuccess: (r) => {
      const pending = r.data?.data?.pendingReview;
      toast({ title: pending ? 'Sent for independent review' : 'Device class set' });
      void qc.invalidateQueries({ queryKey: ['device-class-suggestion', endpointId] });
      void qc.invalidateQueries({ queryKey: ['endpoint', endpointId] });
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message;
      toast({ title: 'Device class not set', description: msg ?? 'The server refused the change.', variant: 'destructive' });
    },
  });
  if (!data?.suggestion || !data.mayAccept) return null;
  const s = data.suggestion;
  const ask = async () => {
    const ok = await confirmAsk({
      title: `Set the device class to ${CLASS_WORD[s.deviceClass] ?? s.deviceClass}?`,
      description: `Now ${CLASS_WORD[data.current] ?? data.current}. Suggested from what the device reported: ${s.basis.join('; ')}. This changes which access and session rules apply to it, and is recorded in the audit log.`,
      confirmLabel: 'Set device class',
    });
    if (ok) apply.mutate(s.deviceClass);
  };
  return (
    <Card data-testid="device-class-suggestion">
      <CardContent className="flex flex-wrap items-center gap-3 py-3 text-sm">
        <span>
          Device class: <strong>{CLASS_WORD[data.current] ?? data.current}</strong>. Its reports suggest <strong>{CLASS_WORD[s.deviceClass] ?? s.deviceClass}</strong>
          {s.virtual ? ' (a virtual machine)' : ''}. Nothing changes unless you apply it.
        </span>
        <Button size="sm" variant="outline" className="ml-auto" onClick={() => { void ask(); }} disabled={apply.isPending}>Apply suggestion</Button>
      </CardContent>
    </Card>
  );
}

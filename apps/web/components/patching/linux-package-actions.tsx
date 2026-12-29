'use client';

/**
 * The Linux management worker's package actions (0.259, §261,
 * pm.linux-package-actions): scan, refresh the repositories, preview a
 * transaction, download it, install it, retry safely and verify.
 *
 * Every button is a request for a signed plan through the approval signer,
 * never an action of its own: a scan, a refresh and a preview need one
 * approver, a download and an install two. A button is drawn only when the
 * server says it works for this device (the worker enrolled and current, the
 * action reported, no pause, a signed inventory); otherwise the reason is
 * said in words. Progress is the server's status, refreshed while anything
 * is still moving: never a percentage.
 *
 * Kept apart from linux-updates.tsx, which shows the inventory and the
 * approvals and draws no control that changes the device (§260).
 */

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  endpointsApi, linuxPackagesApi,
  type LinuxControl, type LinuxControlName, type LinuxPackagesView, type LinuxPkgRef, type LinuxTxnView,
} from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { bytes, triState } from '@/lib/linux-updates';
import { TXN_KIND_WORDS, parseBandwidth, procedureHref, reasonWords, txnFinal, txnStatus } from '@/lib/linux-packages';
import { PackageOpen } from 'lucide-react';

const REASON = { required: true, minLength: 3, maxLength: 500 } as const;
const keyOf = (p: { name: string; arch: string }) => `${p.name}\u0000${p.arch}`;

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

const CONTROL_WORDS: Record<LinuxControlName, string> = {
  scan: 'Scan now', refresh: 'Refresh repositories', preview: 'Preview updates', download: 'Download', install: 'Install', verify: 'Verify installation',
  software: 'Install or remove a package',
};

/** The package token rules (catalog.ts LINUX_PKG_NAME_RE and LINUX_PKG_VERSION_RE); the server and the worker check again. */
const PKG_NAME = /^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$/;
const PKG_EDITION = /^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$/;

/**
 * 0.315 (pm.linux-new-package-install): install one package that is not
 * installed, or remove one, at its exact edition. A signed plan that two
 * approvers approve; never direct. Drawn only when the server offers it.
 */
function SoftwareForm({ endpointId, busy, onAsk }: { endpointId: string; busy: boolean; onAsk: (op: 'install' | 'uninstall', name: string, edition: string) => void }) {
  const [name, setName] = useState('');
  const [edition, setEdition] = useState('');
  const ok = PKG_NAME.test(name) && PKG_EDITION.test(edition);
  return (
    <div className="space-y-2" data-testid="linux-software-form">
      <p className="font-medium">Install or remove a package</p>
      <p className="text-muted-foreground">
        Name one package and its exact edition (version). An install adds it and its new dependencies only; a removal removes it and nothing else.
        The kernel, the package manager, the init system, RustDesk and Rem0te&apos;s own packages are never changed this way. Two approvers approve each request.
      </p>
      <div className="flex flex-wrap items-end gap-2">
        <div className="space-y-1">
          <Label htmlFor={`linux-sw-name-${endpointId}`}>Package</Label>
          <Input id={`linux-sw-name-${endpointId}`} value={name} maxLength={200} onChange={(e) => setName(e.target.value.trim())} placeholder="htop" className="h-8 w-48 font-mono" />
        </div>
        <div className="space-y-1">
          <Label htmlFor={`linux-sw-edition-${endpointId}`}>Edition</Label>
          <Input id={`linux-sw-edition-${endpointId}`} value={edition} maxLength={128} onChange={(e) => setEdition(e.target.value.trim())} placeholder="3.2.2-2" className="h-8 w-48 font-mono" />
        </div>
        <Button size="sm" variant="outline" disabled={busy || !ok} onClick={() => onAsk('install', name, edition)}>Request install</Button>
        <Button size="sm" variant="outline" disabled={busy || !ok} onClick={() => onAsk('uninstall', name, edition)}>Request removal</Button>
      </div>
      {(name || edition) && !ok && <p className="text-muted-foreground">A package name and an edition start with a letter or digit and use only letters, digits and . + : ~ _ -.</p>}
    </div>
  );
}

/** Why a control is not offered, in words. */
function Unavailable({ name, c }: { name: string; c: LinuxControl | { ok: boolean; why: string | null } | undefined }) {
  return <li><span className="font-medium">{name}:</span> {c?.why ?? 'Not available for this device.'}</li>;
}

function useRequest(onDone: () => void) {
  const { toast } = useToast();
  return useMutation({
    mutationFn: (f: () => Promise<unknown>) => f(),
    onSuccess: () => { onDone(); toast({ title: 'Requested', description: 'A plan was sent to the approval signer. It runs on the device only once it is approved.' }); },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' }),
  });
}

function TxnResult({ t }: { t: LinuxTxnView }) {
  const r = t.result;
  if (!r) return null;
  const why = reasonWords(r.reason);
  const proc = procedureHref(r.recovery?.procedure);
  return (
    <div className="space-y-1" data-testid="linux-txn-result">
      {why && <p>{why}</p>}
      {r.detail && <p className="text-muted-foreground">{r.detail}</p>}
      {r.changes && r.changes.length > 0 && (
        <div data-testid="linux-txn-changes">
          <p className="font-medium">What changed since it was approved (a new preview and a new approval are needed):</p>
          <ul className="list-disc pl-5">{r.changes.slice(0, 20).map((c, i) => <li key={i} className="font-mono">{c}</li>)}</ul>
        </div>
      )}
      {r.preflight && r.preflight.length > 0 && <ul className="list-disc pl-5">{r.preflight.map((p, i) => <li key={i}>{p.message}</li>)}</ul>}
      {r.refresh && (
        <div>
          <p>Repositories refreshed: {triState(r.refresh.ok, 'yes', 'no, at least one failed')}</p>
          {r.refresh.repos.length > 0 && <ul className="list-disc pl-5">{r.refresh.repos.map((x) => <li key={x.repo}>{x.repo}: {triState(x.ok, 'refreshed', `failed${x.error ? ` (${x.error})` : ''}`)}</li>)}</ul>}
        </div>
      )}
      {r.scan && <p>Scan {r.scan.posted ? 'received by the server' : `not accepted by the server${r.scan.postError ? `: ${r.scan.postError}` : ''}`}; {r.scan.updates} update(s) reported.</p>}
      {r.packages && r.packages.length > 0 && (
        <ScrollRegion label="Package results" className="overflow-x-auto">
          <table className="w-full text-left text-xs" data-testid="linux-txn-packages">
            <thead className="text-muted-foreground"><tr><th className="py-1 pr-2">Package</th><th className="py-1 pr-2">Approved version</th><th className="py-1 pr-2">Installed now</th><th className="py-1">Result</th></tr></thead>
            <tbody>
              {r.packages.map((p) => (
                <tr key={keyOf(p)} className="border-t">
                  <td className="py-1 pr-2 font-mono">{p.name}{p.arch ? ` (${p.arch})` : ''}</td>
                  <td className="py-1 pr-2 font-mono">{p.want}</td>
                  <td className="py-1 pr-2 font-mono">{p.installed ?? 'not installed or not read'}</td>
                  <td className="py-1"><StatusBadge tone={p.ok === true ? 'success' : p.ok === false ? 'critical' : 'unknown'} label={p.ok === true ? 'Installed' : p.ok === false ? 'Not installed' : 'Not known'} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      )}
      {(t.kind === 'install' || t.kind === 'verify') && r.verified !== undefined && (
        <p>Verified against the package database: {triState(r.verified ?? null, 'yes', 'no', 'not known')}</p>
      )}
      {t.kind === 'install' && r.rebootRequired !== undefined && <p>Restart required: {triState(r.rebootRequired ?? null, 'yes', 'no')}</p>}
      {t.kind === 'install' && r.restartServices !== undefined && <p>Services to restart: {r.restartServices === null ? 'Not known' : r.restartServices.length ? r.restartServices.join(', ') : 'None'}</p>}
      {r.bandwidth && <p>Bandwidth limit: {r.bandwidth.requestedKBps === null ? 'none' : `${r.bandwidth.requestedKBps} KB/s, ${r.bandwidth.applied ? 'applied' : 'not applied'}`}{r.bandwidth.note ? ` (${r.bandwidth.note})` : ''}</p>}
      {r.lockWaitedSec ? <p>Waited {r.lockWaitedSec} s for the package manager&apos;s lock.</p> : null}
      {r.recovery && (
        <p data-testid="linux-txn-recovery">
          {r.recovery.state === 'interrupted' ? 'The transaction was interrupted.' : 'The transaction failed part-way.'} A technician should follow the{' '}
          {proc ? <Link className="underline" href={proc}>recovery procedure</Link> : <span className="font-mono">{r.recovery.procedure}</span>}. The worker never repairs it by itself.
        </p>
      )}
    </div>
  );
}

function PreviewContents({ t }: { t: LinuxTxnView }) {
  const p = t.preview;
  if (!p) return null;
  return (
    <div className="space-y-1" data-testid="linux-txn-preview">
      <p>
        {p.ops.length} operation(s), {p.dependencies} new dependenc{p.dependencies === 1 ? 'y' : 'ies'}, download {bytes(p.downloadBytes)}
        {p.kernel ? ', includes a kernel update' : ''}. {p.pm} on {p.os.id} {p.os.versionId}.
      </p>
      {p.unapproved.length > 0 && <p className="text-status-warning">Not approved now: {p.unapproved.join(', ')}. Approve them, or preview without them.</p>}
      <ScrollRegion label="Transaction operations" className="max-h-64 overflow-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-muted-foreground"><tr><th className="py-1 pr-2">Package</th><th className="py-1 pr-2">From</th><th className="py-1 pr-2">To</th><th className="py-1">Approval</th></tr></thead>
          <tbody>
            {p.ops.map((o) => (
              <tr key={keyOf(o)} className="border-t">
                <td className="py-1 pr-2 font-mono">{o.name}{o.arch ? ` (${o.arch})` : ''}</td>
                <td className="py-1 pr-2 font-mono">{o.from ?? 'not installed'}</td>
                <td className="py-1 pr-2 font-mono">{o.to}</td>
                <td className="py-1">{o.op === 'install' ? 'New dependency' : o.approved ? 'Approved' : 'Not approved'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <p>Repositories: {p.repos.length ? p.repos.map((r) => `${r.id} (${r.signed ? 'signed' : 'not signed'})`).join('; ') : 'none named'}</p>
      {t.manifestSha256 && <p className="text-muted-foreground">Transaction <span className="font-mono">{t.manifestSha256.slice(0, 16)}</span>: exactly this is what an approval covers.</p>}
    </div>
  );
}

/** One transaction: its status in words, what it contains, its result, and what may follow it. */
function TxnRow({ t, onRequested, showDevice }: { t: LinuxTxnView; onRequested: () => void; showDevice?: boolean }) {
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const req = useRequest(onRequested);
  const [bw, setBw] = useState('');
  const st = txnStatus(t.status);
  const bwId = `linux-bw-${t.id}`;
  const p = t.preview;
  const txnWords = p ? `${p.ops.length} operation(s), ${p.dependencies} new dependenc${p.dependencies === 1 ? 'y' : 'ies'}, ${bytes(p.downloadBytes)} to download${p.kernel ? ', a kernel update' : ''}, from ${p.repos.map((r) => `${r.id} (${r.signed ? 'signed' : 'not signed'})`).join('; ') || 'no named repository'}. Transaction ${t.manifestSha256?.slice(0, 16) ?? ''}.` : '';
  const offerInstall = !t.downloadOnly && t.kind === 'preview';
  const offerDownload = t.downloadOnly && t.kind === 'preview';
  const offerRetry = (t.kind === 'install' || t.kind === 'download') && (t.status === 'failed' || t.status === 'refused');
  const offerVerify = t.kind === 'install' && txnFinal(t.status);
  const ask = async (title: string, description: string, confirmLabel: string) => confirmAsk({ title, description, confirmLabel, reason: { label: 'Reason', hint: 'Recorded in the audit log and shown to the approvers.', ...REASON } });
  const withBandwidth = async (kind: 'install' | 'download') => {
    const b = parseBandwidth(bw);
    if (b === undefined) { toast({ title: 'Not requested', description: 'The bandwidth limit is a whole number of KB/s from 0 to 1,000,000, or empty for no limit.', variant: 'destructive' }); return; }
    const reason = await ask(
      kind === 'install' ? 'Request installation of this exact transaction?' : 'Request download of this exact transaction?',
      `${txnWords} Bandwidth limit: ${b === null ? 'none' : `${b} KB/s`}. Two approvers must approve it. Before running, the device checks its lock, disk space and package database, and simulates again: if anything differs it refuses and nothing is installed.`,
      kind === 'install' ? 'Request installation' : 'Request download',
    );
    if (!reason) return;
    req.mutate(() => kind === 'install' ? linuxPackagesApi.install(t.id, { reason, bandwidthKBps: b }) : linuxPackagesApi.download(t.id, { reason, bandwidthKBps: b }));
  };
  const retry = async () => {
    const reason = await ask('Retry safely?', 'This previews the same packages again. The new transaction is shown to you and needs a new approval before anything is installed.', 'Preview again');
    if (reason) req.mutate(() => linuxPackagesApi.retry(t.id, { reason }));
  };
  const verify = async () => {
    const reason = await ask('Verify this installation?', 'The device scans and reads every approved version from its package database. One approver approves the scan.', 'Request verification');
    if (reason) req.mutate(() => linuxPackagesApi.verify(t.id, { reason }));
  };
  return (
    <li className="rounded-md border p-2 space-y-1" data-testid="linux-txn" data-kind={t.kind} data-status={t.status}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{TXN_KIND_WORDS[t.kind] ?? t.kind}{t.downloadOnly && t.kind === 'preview' ? ' (download only)' : ''}</span>
        {showDevice && <span>{t.device}</span>}
        <StatusBadge tone={st.tone} label={st.label} />
        <span className="text-muted-foreground">{formatDate(t.createdAt)}{t.requestedBy ? `, ${t.requestedBy}` : ''}: {t.requestReason}</span>
        {t.status === 'awaiting_approval' && t.job.approvalUrl && <a className="underline" href={t.job.approvalUrl} target="_blank" rel="noreferrer">Open on the approval signer</a>}
      </div>
      <PreviewContents t={t} />
      <TxnResult t={t} />
      <div className="flex flex-wrap items-end gap-2">
        {(t.offers.install.ok || t.offers.download.ok) && (
          <span className="flex flex-col gap-1">
            <Label htmlFor={bwId} className="text-xs">Bandwidth limit (KB/s, empty for none)</Label>
            <Input id={bwId} className="h-8 w-40" inputMode="numeric" value={bw} onChange={(e) => setBw(e.target.value)} />
          </span>
        )}
        {t.offers.install.ok && <Button size="sm" disabled={req.isPending} onClick={() => withBandwidth('install')}>Request installation</Button>}
        {t.offers.download.ok && <Button size="sm" variant="outline" disabled={req.isPending} onClick={() => withBandwidth('download')}>Download</Button>}
        {t.offers.retry.ok && <Button size="sm" variant="outline" disabled={req.isPending} onClick={retry}>Retry safely</Button>}
        {t.offers.verify.ok && <Button size="sm" variant="outline" disabled={req.isPending} onClick={verify}>Verify installation</Button>}
      </div>
      {((offerInstall && !t.offers.install.ok && t.offers.install.why) || (offerDownload && !t.offers.download.ok && t.offers.download.why)
        || (offerRetry && !t.offers.retry.ok && t.offers.retry.why) || (offerVerify && !t.offers.verify.ok && t.offers.verify.why)) && (
        <ul className="text-muted-foreground">
          {offerInstall && !t.offers.install.ok && t.offers.install.why && <Unavailable name="Request installation" c={t.offers.install} />}
          {offerDownload && !t.offers.download.ok && t.offers.download.why && <Unavailable name="Download" c={t.offers.download} />}
          {offerRetry && !t.offers.retry.ok && t.offers.retry.why && <Unavailable name="Retry safely" c={t.offers.retry} />}
          {offerVerify && !t.offers.verify.ok && t.offers.verify.why && <Unavailable name="Verify installation" c={t.offers.verify} />}
        </ul>
      )}
    </li>
  );
}

/** The device's package actions, on its Patches tab under its Linux updates. */
export function LinuxPackageActions({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [downloadOnly, setDownloadOnly] = useState(false);
  const { data, isError } = useQuery<LinuxPackagesView>({
    queryKey: ['linux-packages', endpointId],
    queryFn: () => linuxPackagesApi.endpoint(endpointId).then((r) => r.data.data),
    retry: false,
    // Real progress: the server's state, read again while anything is still moving.
    refetchInterval: (q) => ((q.state.data as LinuxPackagesView | undefined)?.transactions.some((t) => !txnFinal(t.status)) ? 10_000 : 60_000),
  });
  const done = () => { setSel(new Set()); qc.invalidateQueries({ queryKey: ['linux-packages'] }); qc.invalidateQueries({ queryKey: ['linux-updates'] }); };
  const req = useRequest(done);
  if (isError) return <Card data-testid="linux-package-actions"><CardContent className="pt-4 text-xs text-muted-foreground">The device&apos;s package actions could not be read.</CardContent></Card>;
  if (!data) return null;
  if (!data.linux) return null;
  const c = data.controls;
  const chosen: LinuxPkgRef[] = data.eligible.packages.filter((p) => sel.has(keyOf(p))).map((p) => ({ name: p.name, arch: p.arch, version: p.version }));
  const ask = (title: string, description: string, confirmLabel: string) => confirmAsk({ title, description, confirmLabel, reason: { label: 'Reason', hint: 'Recorded in the audit log and shown to the approver.', ...REASON } });
  const simple = async (kind: 'scan' | 'refresh') => {
    const reason = await ask(kind === 'scan' ? 'Scan this device now?' : 'Refresh this device\'s repositories?',
      kind === 'scan' ? 'The worker reads the device\'s updates and sends a signed scan. Nothing is installed. One approver approves it.' : 'The package manager refreshes its repository metadata and reports each repository that failed. Nothing is installed. One approver approves it.',
      kind === 'scan' ? 'Request scan' : 'Request refresh');
    if (reason) req.mutate(() => kind === 'scan' ? linuxPackagesApi.scan(endpointId, { reason }) : linuxPackagesApi.refresh(endpointId, { reason }));
  };
  const preview = async (select: 'all_eligible' | 'selected', dl: boolean, forInstall: boolean) => {
    const n = select === 'all_eligible' ? data.eligible.count : chosen.length;
    const reason = await ask(
      forInstall ? (select === 'all_eligible' ? `Install all ${n} eligible update(s)?` : `Install ${n} selected update(s)?`) : `Preview ${n} update(s)${dl ? ' for download only' : ''}?`,
      `The device simulates the exact transaction first and installs nothing. When the preview is back, it is shown here with every operation, dependency and repository${forInstall ? ', and you request the installation of exactly that transaction (two approvers)' : ''}. The preview itself needs one approver.`,
      'Request preview');
    if (!reason) return;
    req.mutate(() => linuxPackagesApi.preview(endpointId, { reason, downloadOnly: dl, select: select === 'all_eligible' ? 'all_eligible' : { packages: chosen } }));
  };
  const software = async (op: 'install' | 'uninstall', name: string, edition: string) => {
    const reason = await ask(op === 'install' ? `Install ${name} ${edition}?` : `Remove ${name} ${edition}?`,
      op === 'install'
        ? 'The worker simulates the install first and refuses it if it would change anything already installed; then it installs exactly this edition and its new dependencies, as root. Two approvers approve it on the approval signer.'
        : 'The worker refuses the removal if anything depends on the package, if the system needs it, or if it is installed at another edition; then it removes exactly this package and keeps its configuration files. Two approvers approve it on the approval signer.',
      op === 'install' ? 'Request install' : 'Request removal');
    if (reason) req.mutate(() => linuxPackagesApi.software(endpointId, { operation: op, name, edition, reason }));
  };
  const unavailable = (Object.keys(CONTROL_WORDS) as LinuxControlName[]).filter((k) => k !== 'verify' && !c[k]?.available);
  const busy = req.isPending;
  const max = data.maxPackages;
  return (
    <Card data-testid="linux-package-actions">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm flex items-center gap-2"><PackageOpen className="h-4 w-4" />Linux package actions</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">
          Each action is a signed plan the Linux management worker runs only once it is approved: scans, refreshes and previews by one approver, downloads and installs by two.
          Tested against a simulated worker and transcribed package-manager output only; not yet on a real Linux server.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          {c.scan?.available && <Button size="sm" variant="outline" disabled={busy} onClick={() => simple('scan')}>Scan now</Button>}
          {c.refresh?.available && <Button size="sm" variant="outline" disabled={busy} onClick={() => simple('refresh')}>Refresh repositories</Button>}
          {c.preview?.available && c.install?.available && data.eligible.count > 0 && data.eligible.count <= max && (
            <Button size="sm" disabled={busy} onClick={() => preview('all_eligible', false, true)}>Install all eligible</Button>
          )}
        </div>
        {unavailable.length > 0 && (
          <ul className="text-muted-foreground" data-testid="linux-package-unavailable" aria-label="Actions not available for this device">
            {unavailable.map((k) => <Unavailable key={k} name={CONTROL_WORDS[k]} c={c[k]} />)}
          </ul>
        )}
        {data.eligible.count > max && <p className="text-status-warning">{data.eligible.count} updates are eligible; one transaction installs at most {max}. Select up to {max}.</p>}
        {c.preview?.available && (
          data.eligible.count === 0
            ? <p className="text-muted-foreground">No update is approved and eligible for installation on this device now.</p>
            : (
              <div className="space-y-2" data-testid="linux-eligible">
                <p>Approved and eligible: {data.eligible.count} update(s).</p>
                <ScrollRegion label="Eligible updates" className="max-h-48 overflow-auto">
                  <ul className="space-y-0.5">
                    {data.eligible.packages.map((p) => {
                      const k = keyOf(p);
                      const id = `linux-elig-${p.name}-${p.arch}`;
                      return (
                        <li key={k}>
                          <label htmlFor={id} className="flex min-h-6 items-center gap-2 font-mono">
                            <input id={id} type="checkbox" checked={sel.has(k)}
                              onChange={(e) => setSel((s) => { const n = new Set(s); if (e.target.checked) n.add(k); else n.delete(k); return n; })} />
                            {p.name} ({p.arch}) {p.version}{p.kernel ? ', kernel' : ''}
                          </label>
                        </li>
                      );
                    })}
                  </ul>
                </ScrollRegion>
                <div className="flex flex-wrap items-center gap-2">
                  <label htmlFor={`linux-dl-${endpointId}`} className="flex min-h-6 items-center gap-1">
                    <input id={`linux-dl-${endpointId}`} type="checkbox" checked={downloadOnly} disabled={!c.download?.available} onChange={(e) => setDownloadOnly(e.target.checked)} />
                    Download only
                  </label>
                  <Button size="sm" variant="outline" disabled={busy || chosen.length === 0 || chosen.length > max} onClick={() => preview('selected', downloadOnly && !!c.download?.available, false)}>Preview updates</Button>
                  {c.install?.available && <Button size="sm" disabled={busy || chosen.length === 0 || chosen.length > max} onClick={() => preview('selected', false, true)}>Install selected</Button>}
                  <span className="text-muted-foreground">{chosen.length ? `${chosen.length} selected.` : 'Select updates to preview or install them.'}</span>
                </div>
              </div>
            )
        )}
        {c.software?.available && <SoftwareForm endpointId={endpointId} busy={busy} onAsk={software} />}
        {data.transactions.length > 0 ? (
          <div className="space-y-1">
            <p className="font-medium">Recent package actions</p>
            <ul className="space-y-2" aria-label="Recent package actions">
              {data.transactions.map((t) => <TxnRow key={t.id} t={t} onRequested={done} />)}
            </ul>
          </div>
        ) : <p className="text-muted-foreground">No package action has been requested for this device.</p>}
      </CardContent>
    </Card>
  );
}

/** One customer's recent package actions, and "Install all eligible" for chosen Linux devices (one plan per device). */
export function LinuxPackageCustomerPanel({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const [sel, setSel] = useState<Set<string>>(new Set());
  const { data: txns = [], isError } = useQuery<LinuxTxnView[]>({
    queryKey: ['linux-packages', 'customer', businessId],
    queryFn: () => linuxPackagesApi.forCustomer(businessId).then((r) => ((r.data.data as { transactions?: LinuxTxnView[] })?.transactions ?? [])),
    retry: false,
    refetchInterval: (q) => (((q.state.data as LinuxTxnView[] | undefined) ?? []).some((t) => !txnFinal(t.status)) ? 10_000 : 60_000),
  });
  const { data: devices = [] } = useQuery<{ id: string; name: string; hostname: string | null; platform: string | null }[]>({
    queryKey: ['linux-packages', 'devices', businessId],
    queryFn: () => endpointsApi.list({ businessId, limit: '200' }).then((r) => ((r.data?.data?.endpoints ?? []) as { id: string; name: string; hostname: string | null; platform: string | null }[]).filter((e) => /^linux/i.test(e.platform ?? ''))),
  });
  const many = useMutation({
    mutationFn: (b: { reason: string; endpointIds: string[] }) => linuxPackagesApi.previewMany({ businessId, endpointIds: b.endpointIds, reason: b.reason, downloadOnly: false }).then((r) => r.data.data as { results: { endpointId: string; ok: boolean; message?: string }[] }),
    onSuccess: (d) => {
      setSel(new Set());
      qc.invalidateQueries({ queryKey: ['linux-packages'] });
      const bad = d.results.filter((r) => !r.ok);
      const name = (id: string) => devices.find((x) => x.id === id)?.hostname ?? devices.find((x) => x.id === id)?.name ?? id;
      toast(bad.length
        ? { title: `${d.results.length - bad.length} previewed, ${bad.length} refused`, description: bad.slice(0, 3).map((r) => `${name(r.endpointId)}: ${r.message ?? 'refused'}`).join(' '), variant: 'destructive' }
        : { title: 'Previews requested', description: `${d.results.length} device(s), one plan each.` });
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const go = async () => {
    const reason = await confirmAsk({
      title: `Install all eligible updates on ${sel.size} device(s)?`,
      description: 'Each device simulates its own exact transaction first (one plan per device, one approver each). Each preview then shows its operations here, and the installation of exactly that transaction is requested from it (two approvers).',
      confirmLabel: 'Request previews', reason: { label: 'Reason', hint: 'Recorded in the audit log.', ...REASON },
    });
    if (reason) many.mutate({ reason, endpointIds: [...sel] });
  };
  return (
    <Card data-testid="linux-package-customer">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><PackageOpen className="h-4 w-4" />Linux package actions</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        {devices.length === 0 ? <p className="text-muted-foreground">No Linux devices in this customer.</p> : (
          <div className="space-y-2">
            <ScrollRegion label="Linux devices" className="max-h-48 overflow-auto">
              <ul className="space-y-0.5">
                {devices.map((d) => (
                  <li key={d.id}>
                    <label htmlFor={`linux-dev-${d.id}`} className="flex min-h-6 items-center gap-2">
                      <input id={`linux-dev-${d.id}`} type="checkbox" checked={sel.has(d.id)}
                        onChange={(e) => setSel((s) => { const n = new Set(s); if (e.target.checked) n.add(d.id); else n.delete(d.id); return n; })} />
                      {d.hostname ?? d.name}
                    </label>
                  </li>
                ))}
              </ul>
            </ScrollRegion>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" disabled={many.isPending || sel.size === 0 || sel.size > 50} onClick={go}>Install all eligible</Button>
              <span className="text-muted-foreground">{sel.size ? `${sel.size} selected (at most 50).` : 'Select devices. A device that cannot run it is refused with its reason.'}</span>
            </div>
          </div>
        )}
        {isError && <p className="text-muted-foreground">Recent package actions could not be read.</p>}
        {txns.length > 0 ? (
          <ul className="space-y-2" aria-label="Recent package actions in this customer">
            {txns.map((t) => <TxnRow key={t.id} t={t} showDevice onRequested={() => qc.invalidateQueries({ queryKey: ['linux-packages'] })} />)}
          </ul>
        ) : !isError && <p className="text-muted-foreground">No package action has been requested in this customer.</p>}
      </CardContent>
    </Card>
  );
}

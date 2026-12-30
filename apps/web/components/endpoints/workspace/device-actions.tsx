'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import {
  Archive, ArchiveRestore, ChevronDown, Link2, Copy, Download, Eye, Loader2, MoreHorizontal, PackageCheck, PlayCircle, SquareTerminal, Stethoscope, Wrench, FileDown, LayoutGrid,
} from 'lucide-react';
import { endpointsApi, diagnosticsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { ConfirmDialog } from '@/components/common/confirm-dialog';
import { Label } from '@/components/ui/label';
import { RETIRED_REASON_LABEL, RETIRED_REASONS, type RetiredReason } from '@/lib/inventory-state';
import { CAP, usePermissions } from '@/lib/auth';
import { connectivityFrom, connectivityLabel } from '@/lib/connectivity';
import { useToast } from '@/hooks/use-toast';
import type { WorkspaceTab } from './device-model';
import { AgentActionDialogs, UPGRADE_LABEL, UpgradeButton, upgradeView, type AgentActions } from './agent-actions';

/**
 * CONNECT · TOOLS · DIAGNOSE · RUN ACTION · PATCH · MORE.
 *
 * 0.75: Tools opens the Tools panel (tools-panel.tsx), which lists every tool
 * by group with whether it can work here and why, and opens the existing tab
 * for it.
 *
 * A primary button that cannot work for this computer is disabled and the
 * reason is printed under the bar — a tooltip on a disabled button never
 * shows. Archive and the other rare or destructive things live in MORE, each
 * behind a confirmation that names what it does; nothing destructive sits
 * next to Connect. None of this is a control: every route re-checks.
 *
 * 0.37: with computers:edit, the agent's own buttons sit here too, from the
 * same read, mutations and dialogs as the Agent card (agent-actions.tsx):
 * Upgrade to full agent on a standard Windows agent (always a button —
 * disabled with its reason, the fix and Devices → Full agent when the server
 * does not offer it; "Upgrade requested — waiting for check-in" while a
 * request is open), Update agent, and the manual command on Linux and macOS.
 *
 * 0.88 (P1-2): the green "Full agent" chip is gone — it read as a health
 * status, and the attention strip already names the agent and its version. A
 * signed agent's "Check for update now" is in More. On a phone Diagnose, Run
 * action and Patch are in More too, so the header is one row of buttons.
 */

type Confirm = 'archive' | 'restore' | 'reinstall' | null;

const CONFIRM_TEXT: Record<Exclude<Confirm, null>, { title: string; label: string; destructive: boolean; body: (name: string) => string }> = {
  archive: {
    title: 'Archive this device?', label: 'Archive device', destructive: true,
    body: (n) => `${n} leaves the device list and nobody can connect to it until it is restored. Its history is kept. Nothing is changed on the device itself.`,
  },
  restore: {
    title: 'Restore this device?', label: 'Restore device', destructive: false,
    body: (n) => `${n} returns to the device list and the people with access can connect to it again.`,
  },
  reinstall: {
    title: 'Reinstall the agent?', label: 'Queue reinstall', destructive: false,
    body: (n) => `The installer re-runs on ${n} at its next heartbeat. It keeps the server settings, password and enrolment, replaces the agent and pulls the current RustDesk client. It is a software install on someone's device.`,
  },
};

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

export function DeviceActions({
  endpointId, ep, onConnect, onViewOnly, connecting, onOpenTab, onTools, onTerminal, perms, actionReason, reportsInventory, agent,
}: {
  endpointId: string;
  ep: Record<string, unknown>;
  onConnect: () => void;
  onViewOnly: () => void;
  connecting: boolean;
  onOpenTab: (t: WorkspaceTab) => void;
  /** 0.75: opens the Tools panel; absent without computers:view. */
  onTools?: () => void;
  /** 0.87: opens the Terminal tab; absent where the computer has no terminal tab. */
  onTerminal?: () => void;
  perms: { view: boolean; edit: boolean; remove: boolean; technician: boolean };
  /** Why RUN ACTION cannot work here, or null. */
  actionReason: string | null;
  reportsInventory: boolean;
  /** The agent's actions (0.37), shared with the Agent card; given only to someone with computers:edit. */
  agent?: AgentActions;
}) {
  const { toast } = useToast();
  const router = useRouter();
  const qc = useQueryClient();
  const [confirm, setConfirm] = useState<Confirm>(null);
  const { can } = usePermissions();
  // 0.48.2: a reinstall link for a computer that can no longer take a queued
  // reinstall (agent removed, broken or silent). It opens Add device bound to
  // this computer, so the new install re-attaches to this record — history,
  // site, groups and settings kept — instead of enrolling a duplicate.
  const canLink = can(CAP.COMPUTERS_ADD) && ep.status !== 'ARCHIVED';
  const reinstallHref = `/endpoints/enroll?endpointId=${encodeURIComponent(endpointId)}${
    typeof ep.customerId === 'string' ? `&businessId=${encodeURIComponent(ep.customerId)}` : ''}`;
  const conn = connectivityFrom(ep);
  const name = (ep.name as string) ?? 'This device';
  const archived = ep.status === 'ARCHIVED';
  const rustdeskId = (ep.rustdeskNode as { rustdeskId?: string | null } | null)?.rustdeskId;
  // 0.256 (§258): enrolled headless — named by a management ID, with no
  // RustDesk at all. Nothing can connect, so no Connect button is drawn.
  const headless = !rustdeskId && !!(ep.rustdeskNode as { managementId?: string | null } | null)?.managementId;
  const connectReason = archived
    ? 'This device is archived. Restore it from More first.'
    : !rustdeskId ? 'This device has not finished enrolment, so it has no RustDesk ID to connect to.' : null;

  // 0.279 (§286): why it is retired, chosen in the archive dialog (default Archived).
  const [retireReason, setRetireReason] = useState<RetiredReason>('archived');
  const archive = useMutation({
    mutationFn: () => endpointsApi.archive(endpointId, retireReason),
    onSuccess: () => {
      setConfirm(null);
      toast({ title: 'Device archived', description: 'Restore it from its page if that was a mistake.' });
      router.push('/endpoints');
    },
    onError: (e) => toast({ title: 'Not archived', description: apiMessage(e, 'Failed to archive'), variant: 'destructive' }),
  });
  const restore = useMutation({
    mutationFn: () => endpointsApi.restore(endpointId),
    onSuccess: () => {
      setConfirm(null);
      toast({ title: 'Device restored' });
      qc.invalidateQueries({ queryKey: ['endpoint', endpointId] });
    },
    onError: (e) => toast({ title: 'Not restored', description: apiMessage(e, 'Failed to restore'), variant: 'destructive' }),
  });
  const reinstall = useMutation({
    mutationFn: () => endpointsApi.reinstallAgent(endpointId),
    onSuccess: () => {
      setConfirm(null);
      toast({ title: 'Reinstall queued', description: 'The installer re-runs on this device at its next heartbeat.' });
      qc.invalidateQueries({ queryKey: ['endpoint-inventory', endpointId] });
    },
    onError: (e) => {
      setConfirm(null);
      toast({ title: 'Cannot reinstall from here', description: apiMessage(e, 'Could not queue the reinstall'), variant: 'destructive' });
    },
  });
  const busy = archive.isPending || restore.isPending || reinstall.isPending;

  const reasons: { label: string; why: string; extra?: React.ReactNode; testId?: string }[] = [];
  if (connectReason && !headless) reasons.push({ label: 'Connect', why: connectReason });
  // Owner decision 5 (0.87): "Run action unavailable: no approval signer"
  // was a line under every device header. The reason is now the disabled
  // button's own description (title, and aria-describedby for a screen
  // reader) and the Tools panel's, where it is looked for.

  // The agent's buttons (0.37), from GET /endpoints/:id/agent.
  const a = agent?.a;
  const up = agent ? upgradeView(a, perms.edit) : null;
  // A signed agent's update is a check, kept in More (0.88).
  const signedCheck = !!a && a.kind === 'signed' && !a.update.command;
  if (a && up?.state === 'blocked') {
    const extra = up.link && up.link.href !== '/endpoints/full-agent' ? up.link : null;
    reasons.push({
      label: UPGRADE_LABEL, why: up.reason, testId: 'header-upgrade-reason',
      extra: <> {up.fix && <>What to do: {up.fix} </>}{extra && <>See <Link className="underline" href={extra.href}>{extra.label}</Link>. </>}<Link className="underline" href="/endpoints/full-agent" data-testid="header-upgrade-full-agent-link">Devices → Full agent</Link>.</>,
    });
  }
  if (a && !a.update.command && !a.update.possible && a.update.reason) reasons.push({ label: a.update.label, why: a.update.reason, testId: 'header-update-reason' });

  return (
    <div className="space-y-1.5 max-w-full" data-testid="device-actions">
      <div className="flex flex-wrap items-center gap-2">
        {headless ? (
          <span className="text-sm text-muted-foreground" data-testid="action-no-remote-control">No remote control installed</span>
        ) : (
          <Button size="sm" onClick={onConnect} disabled={connecting || !!connectReason} data-testid="action-connect" title="Remote control through RustDesk">
            <PlayCircle className="h-4 w-4 mr-1.5" />Connect
          </Button>
        )}
        {onTerminal && (
          <Button size="sm" variant="outline" onClick={onTerminal} data-testid="action-terminal" title="A command prompt on this device, in the background" aria-label="Terminal">
            {/* 0.88: the icon alone on a phone, so the header's buttons are one row. */}
            <SquareTerminal className="h-4 w-4 sm:mr-1.5" aria-hidden="true" /><span className="hidden sm:inline">Terminal</span>
          </Button>
        )}
        {perms.view && onTools && (
          <Button size="sm" variant="outline" onClick={onTools} aria-haspopup="dialog" data-testid="action-tools">
            <LayoutGrid className="h-4 w-4 mr-1.5" />Tools
          </Button>
        )}
        {perms.view && (
          <Button size="sm" variant="outline" className="hidden sm:inline-flex" onClick={() => onOpenTab('diagnostics')} data-testid="action-diagnose">
            <Stethoscope className="h-4 w-4 mr-1.5" />Diagnose
          </Button>
        )}
        {perms.view && (
          <span className="hidden sm:inline-flex" title={actionReason && actionReason !== 'Checking…' ? `Run action unavailable: ${actionReason}` : undefined}>
            <Button size="sm" variant="outline" onClick={() => onOpenTab('actions')} disabled={!!actionReason} data-testid="action-run"
              aria-describedby={actionReason && actionReason !== 'Checking…' ? 'action-run-reason' : undefined}>
              <Wrench className="h-4 w-4 mr-1.5" />Run action
            </Button>
            {actionReason && actionReason !== 'Checking…' && <span id="action-run-reason" className="sr-only" data-testid="action-run-reason">{actionReason}</span>}
          </span>
        )}
        {perms.view && (
          <Button size="sm" variant="outline" className="hidden sm:inline-flex" onClick={() => onOpenTab('patches')} data-testid="action-patch">
            <PackageCheck className="h-4 w-4 mr-1.5" />Patch
          </Button>
        )}
        {/* 0.87 (F-7): More sits with the actions it extends, before the agent's own cluster, so a
            narrow window wraps the agent group to a second line instead of leaving More alone there. */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="sm" variant="outline" aria-label="More actions" data-testid="action-more">
              <MoreHorizontal className="h-4 w-4 sm:mr-1" aria-hidden="true" /><span className="hidden sm:inline">More</span><ChevronDown className="h-3.5 w-3.5 ml-1 opacity-60" aria-hidden="true" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-64">
            {/* 0.88 (P1-2): on a phone Diagnose, Run action and Patch live here
                rather than taking two rows of the header; the tabs they open
                are the same. */}
            {perms.view && (
              <>
                <DropdownMenuItem className="sm:hidden" onSelect={() => onOpenTab('diagnostics')} data-testid="more-diagnose">
                  <Stethoscope className="h-4 w-4 mr-2" />Diagnose
                </DropdownMenuItem>
                <DropdownMenuItem className="sm:hidden" disabled={!!actionReason} onSelect={() => onOpenTab('actions')} data-testid="more-run"
                  title={actionReason && actionReason !== 'Checking…' ? `Run action unavailable: ${actionReason}` : undefined}>
                  <Wrench className="h-4 w-4 mr-2" />Run action
                </DropdownMenuItem>
                <DropdownMenuItem className="sm:hidden" onSelect={() => onOpenTab('patches')} data-testid="more-patch">
                  <PackageCheck className="h-4 w-4 mr-2" />Patch
                </DropdownMenuItem>
                <DropdownMenuSeparator className="sm:hidden" />
              </>
            )}
            {/* 0.88: a signed agent's "Check for update now" is a routine check,
                not something the header should spend a row on. When the agent is
                out of date, the header's "Agent out of date" chip runs it. */}
            {a && signedCheck && (
              <DropdownMenuItem onSelect={agent!.askUpdate} disabled={!a.update.possible || agent!.update.isPending} data-testid="header-update-agent"
                title={a.update.possible ? undefined : a.update.reason ?? undefined}>
                {agent!.update.isPending ? <Loader2 className="h-4 w-4 mr-2 animate-spin" /> : <Wrench className="h-4 w-4 mr-2" />}{a.update.label}
              </DropdownMenuItem>
            )}
            {/* View-only is enforced only for preset-backed technician grants,
                and only by refusing a launch the computer cannot restrict. For
                anyone else the server has never applied it, so it is not
                offered rather than implying a restriction that does not exist
                (0.25.0). */}
            {/* 0.256 (§258): nothing to connect to on a headless computer, so not drawn. */}
            {!headless && (<>
              {perms.technician && (
                <DropdownMenuItem disabled={connecting || !!connectReason} onSelect={onViewOnly}>
                  <Eye className="h-4 w-4 mr-2" />Connect view-only
                </DropdownMenuItem>
              )}
            </>)}
            {perms.view && (
              <DropdownMenuItem asChild>
                <a href={diagnosticsApi.reportUrl(endpointId)}><FileDown className="h-4 w-4 mr-2" />Download diagnostics report</a>
              </DropdownMenuItem>
            )}
            {perms.edit && reportsInventory && !archived && (
              <DropdownMenuItem onSelect={() => setConfirm('reinstall')}>
                <Download className="h-4 w-4 mr-2" />Reinstall agent at next check-in…
              </DropdownMenuItem>
            )}
            {canLink && (
              <DropdownMenuItem asChild>
                <Link href={reinstallHref} data-testid="action-reinstall-link"><Link2 className="h-4 w-4 mr-2" />Reinstall manually (download link)…</Link>
              </DropdownMenuItem>
            )}
            {perms.remove && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">Removes access</DropdownMenuLabel>
                {archived ? (
                  <DropdownMenuItem onSelect={() => setConfirm('restore')}>
                    <ArchiveRestore className="h-4 w-4 mr-2" />Restore device…
                  </DropdownMenuItem>
                ) : (
                  <DropdownMenuItem className="text-status-critical focus:text-status-critical" onSelect={() => { setRetireReason('archived'); setConfirm('archive'); }}>
                    <Archive className="h-4 w-4 mr-2" />Archive device…
                  </DropdownMenuItem>
                )}
              </>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
        {a && up && <UpgradeButton view={up} onClick={agent!.askMigrate} testId="header-upgrade-full-agent" />}
        {a && (a.update.command ? (
          <Button size="sm" variant="outline" onClick={() => agent!.copy(a.update.command!)} title={a.update.command} data-testid="header-agent-command">
            <Copy className="h-4 w-4 mr-1.5" />Copy update command
          </Button>
        ) : a.kind !== 'unknown' && !signedCheck && (
          <span title={a.update.possible ? undefined : a.update.reason ?? undefined} className="inline-flex max-w-full">
            <Button size="sm" variant="outline" onClick={agent!.askUpdate} disabled={!a.update.possible || agent!.update.isPending} data-testid="header-update-agent">
              {agent!.update.isPending ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : <Wrench className="h-4 w-4 mr-1.5" />}{a.update.label}
            </Button>
          </span>
        ))}
      </div>
      {canLink && conn !== 'online' && (
        <p className="text-xs text-muted-foreground" data-testid="header-reinstall-hint">
          <span className="font-medium text-foreground">{connectivityLabel(conn, ep.lastSeenAt)}.</span>{' '}
          If its agent stopped, was removed or the device was rebuilt, reinstall it by hand:{' '}
          <Link className="underline font-medium text-foreground" href={reinstallHref}>make a reinstall link for {name}</Link>.
          It re-attaches to this device and keeps its history and settings.
        </p>
      )}
      {reasons.length > 0 && (
        <ul className="text-xs text-muted-foreground space-y-0.5" data-testid="action-reasons">
          {reasons.map((r) => <li key={r.label} data-testid={r.testId}><span className="font-medium text-foreground">{r.label}</span> unavailable: {r.why}{r.extra}</li>)}
        </ul>
      )}
      {a && up?.state === 'pending' && (
        <p className="text-xs text-muted-foreground" data-testid="header-upgrade-pending">
          <span className="font-medium text-foreground">{UPGRADE_LABEL}:</span> {up.text} Follow it on the Agent card or <Link className="underline" href="/endpoints/agent-migrations">Agent migrations</Link>.
        </p>
      )}
      {a?.update.command && (
        <p className="text-xs text-muted-foreground break-all" data-testid="header-agent-command-text">
          <span className="font-medium text-foreground">{a.update.label}</span> on the device: <code className="rounded bg-muted px-1">{a.update.command}</code>
        </p>
      )}
      {agent && <AgentActionDialogs actions={agent} />}

      {confirm && (
        <ConfirmDialog
          open
          onOpenChange={(o) => { if (!o && !busy) setConfirm(null); }}
          title={CONFIRM_TEXT[confirm].title}
          description={CONFIRM_TEXT[confirm].body(name)}
          confirmLabel={CONFIRM_TEXT[confirm].label}
          destructive={CONFIRM_TEXT[confirm].destructive}
          loading={busy}
          onConfirm={() => (confirm === 'archive' ? archive.mutate() : confirm === 'restore' ? restore.mutate() : reinstall.mutate())}
        >
          {confirm === 'archive' && (
            <div className="space-y-1.5" data-testid="archive-reason">
              <Label htmlFor="archive-reason-select">Why is it leaving?</Label>
              <select id="archive-reason-select" className="h-9 w-full rounded-md border bg-background px-2 text-sm" value={retireReason}
                onChange={(e) => setRetireReason(e.target.value as RetiredReason)} data-testid="archive-reason-select">
                {RETIRED_REASONS.map((r) => <option key={r} value={r}>{RETIRED_REASON_LABEL[r]}</option>)}
              </select>
              <p className="text-xs text-muted-foreground">Recorded with the date, and shown as its inventory state: Retired.</p>
            </div>
          )}
        </ConfirmDialog>
      )}
    </div>
  );
}

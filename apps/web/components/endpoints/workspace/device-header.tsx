'use client';
import { FavoriteButton } from '@/components/layout/record-bar';
import { shownAgentVersion, type AgentVersionView } from '@/lib/agent-version';

import Link from 'next/link';
import {
  AlertTriangle, Bell, BellRing, CheckCircle2, Cpu, KeyRound, PackageCheck, PowerOff, RotateCw, ShieldCheck,
} from 'lucide-react';
import { cn, formatDate } from '@/lib/utils';
import type { InventoryPayload } from '@/components/endpoints/endpoint-specs';
import type { Patches } from '@/components/endpoints/endpoint-patches';
import {
  agentSilentAlert, ago, agentType, alertHref, deviceStatus, HEARTBEAT_STALE_MS, isStale, openAlerts, STATUS_DOT, worstSeverity,
  type WorkspaceTab,
} from './device-model';
import type { MonitoringView } from './use-device-data';
import { RenameDevice } from './device-naming';

/**
 * The top of a computer's page: who it is, whether it is reachable, and what
 * needs attention — each from data the page already reads, each with its age
 * where age matters, and each a link to the tab that explains it.
 */

type Tone = 'critical' | 'warning' | 'info' | 'ok' | 'muted';

const TONE: Record<Tone, string> = {
  critical: 'border-status-critical-base/40 bg-status-critical-soft text-status-critical hover:bg-status-critical-soft/80',
  warning: 'border-status-warning-base/40 bg-status-warning-soft text-status-warning hover:bg-status-warning-soft/80',
  info: 'border-status-info-base/40 bg-status-info-soft text-status-info hover:bg-status-info-soft/80',
  ok: 'border-status-success-base/40 bg-status-success-soft text-status-success hover:bg-status-success-soft/80',
  muted: 'border-border bg-muted/40 text-muted-foreground hover:bg-muted',
};

interface Item {
  key: string;
  tone: Tone;
  icon: React.ElementType;
  label: string;
  detail?: string;
  tab?: WorkspaceTab;
  href?: string;
  title?: string;
  /** 0.37: an action instead of a tab (Agent out of date opens the agent's upgrade). */
  onClick?: () => void;
}

function Chip({ item, onOpen }: { item: Item; onOpen: (t: WorkspaceTab) => void }) {
  const Icon = item.icon;
  const cls = cn('inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-medium transition-colors text-left', TONE[item.tone]);
  const body = (
    <>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{item.label}</span>
      {item.detail && <span className="font-normal">· {item.detail}</span>}
    </>
  );
  if (item.onClick) return <button type="button" className={cls} title={item.title} onClick={item.onClick} data-testid={`attention-${item.key}`}>{body}</button>;
  if (item.href) return <Link href={item.href} className={cls} title={item.title} data-testid={`attention-${item.key}`}>{body}</Link>;
  if (item.tab) {
    const tab = item.tab;
    return <button type="button" className={cls} title={item.title} onClick={() => onOpen(tab)} data-testid={`attention-${item.key}`}>{body}</button>;
  }
  return <span className={cls} title={item.title} data-testid={`attention-${item.key}`}>{body}</span>;
}

function attentionItems(
  ep: Record<string, unknown>,
  mon: { data?: MonitoringView; isError: boolean },
  patches: { data?: Patches; isError: boolean },
  inv: InventoryPayload | undefined,
  agentAction: AgentChipAction | undefined,
): Item[] {
  const items: Item[] = [];
  const agent = agentType(ep);

  // A computer heartbeating with a secret the server does not hold looks
  // offline and ignores every request — that outranks everything else.
  if (inv?.secretMismatch) {
    items.push({ key: 'secret', tone: 'critical', icon: KeyRound, label: 'Heartbeats refused', detail: 'new device secret', tab: 'overview', title: 'This device is calling in with a device secret the server does not hold. Review it on the Overview tab.' });
  }

  // Alerts. `alerts` is null when the viewer may not see them; say nothing then.
  if (mon.data && mon.data.alerts !== null) {
    const open = openAlerts(mon.data.alerts);
    const worst = worstSeverity(open);
    if (open.length === 0) {
      items.push({ key: 'alerts', tone: 'ok', icon: Bell, label: 'No open alerts', tab: 'monitoring' });
    } else {
      items.push({
        key: 'alerts', tone: worst === 'CRITICAL' ? 'critical' : worst === 'WARNING' ? 'warning' : 'info', icon: BellRing,
        label: `${open.length} open alert${open.length === 1 ? '' : 's'}`, detail: `worst: ${worst?.toLowerCase()}`, tab: 'monitoring',
      });
    }
  } else if (mon.isError) {
    items.push({ key: 'alerts', tone: 'muted', icon: Bell, label: 'Alerts unavailable', tab: 'monitoring' });
  }
  // 0.36: an open agent-silent alert links straight to itself.
  const silent = agentSilentAlert(mon.data?.alerts);
  if (silent) {
    items.push({
      key: 'agent-silent-alert', tone: 'warning', icon: BellRing, label: 'Agent silent alert', detail: `since ${ago(silent.firstSeenAt)}`,
      href: alertHref(silent), title: `${silent.title}. Use Update agent at the top of this page or on the Agent card, or re-run the installer on the machine.`,
    });
  }

  // Patch status, from the same summary the Patches tab leads with.
  const s = patches.data?.summary;
  if (s) {
    const stale = s.evidence.freshness === 'stale';
    const scanAge = s.evidence.at ? `scan ${ago(s.evidence.at)}${stale ? ', stale' : ''}` : undefined;
    if (s.rebootRequired) {
      items.push({ key: 'restart', tone: 'warning', icon: RotateCw, label: 'Restart pending', detail: scanAge, tab: 'patches' });
    }
    if (s.evidence.source === 'none') {
      items.push({ key: 'updates', tone: 'muted', icon: PackageCheck, label: 'Updates not scanned yet', tab: 'patches' });
    } else if (s.pendingCount > 0) {
      items.push({ key: 'updates', tone: 'warning', icon: PackageCheck, label: `${s.pendingCount} update${s.pendingCount === 1 ? '' : 's'} pending`, detail: scanAge, tab: 'patches' });
    } else {
      items.push({ key: 'updates', tone: stale ? 'warning' : 'ok', icon: stale ? AlertTriangle : CheckCircle2, label: 'No pending updates', detail: scanAge, tab: 'patches' });
    }
  } else if (inv?.inventory?.rebootRequired) {
    // Patches route unavailable: the inventory still says whether a restart is pending.
    items.push({ key: 'restart', tone: 'warning', icon: RotateCw, label: 'Restart pending', detail: inv.inventory.updatesCheckedAt ? `checked ${ago(inv.inventory.updatesCheckedAt)}` : undefined, tab: 'patches' });
  }

  // 0.326 (§352): Windows out of support, or ending soon, as the server decided it; the Patches tab explains it.
  const ws = patches.data?.windowsSupport;
  if (ws && (ws.state === 'ended' || ws.state === 'ending')) {
    items.push({
      key: 'os-support', tone: ws.state === 'ended' ? 'critical' : 'warning', icon: AlertTriangle,
      label: ws.state === 'ended' ? 'Windows out of support' : 'Support ending soon', detail: ws.endsOn ? `${ws.state === 'ended' ? 'ended' : 'ends'} ${ws.endsOn}` : undefined,
      tab: 'patches', title: ws.detail,
    });
  }
  // 0.326 (pm.quality-update-staleness): a monthly update released more than 45 days ago that this revision lacks.
  const qu = patches.data?.qualityUpdates;
  if (qu?.state === 'behind' && qu.missing) {
    items.push({ key: 'monthly-update', tone: 'warning', icon: PackageCheck, label: 'Monthly update missing', detail: `released ${qu.missing.releasedAt}`, tab: 'patches', title: qu.detail });
  }

  // The agent — which decides what the rest of the page can show.
  if (inv && agent.kind !== 'rustdesk-only') {
    if (!inv.agentBound) {
      items.push({ key: 'agent-unbound', tone: 'warning', icon: AlertTriangle, label: 'Cannot report specs', detail: 'enrolled before device secrets', tab: 'overview' });
    } else if (inv.agent.outdated) {
      // 0.37: opens the same action as the header's button, or points to the Agent card when there is none.
      items.push({
        key: 'agent-outdated', tone: 'warning', icon: AlertTriangle, label: 'Agent out of date', detail: `needs v${inv.agent.required}`, tab: 'overview',
        ...(agentAction ? { onClick: agentAction.run, title: agentAction.title } : { title: 'See the Agent card on the Overview tab.' }),
      });
    }
  }
  // 0.70.1: a signed agent on the published build shows the published release, whatever label it last recorded.
  const view = ep.agentVersionView as AgentVersionView | undefined;
  const shown = shownAgentVersion(view, typeof ep.agentVersion === 'string' ? ep.agentVersion : null);
  const version = shown ? `v${shown}` : undefined;
  items.push({
    // 0.208 (§202): the standard Windows agent is marked as reduced security, not as information.
    key: 'agent', tone: agent.kind === 'standard' && !agent.readOnlyOs ? 'warning' : 'info', icon: agent.kind === 'signed' ? ShieldCheck : agent.kind === 'rustdesk-only' ? PowerOff : Cpu,
    label: agent.label, detail: agent.kind === 'rustdesk-only' ? undefined : version, href: '/docs/capabilities',
    title: view?.detail ? `${agent.explanation} ${view.detail}` : agent.explanation,
  });
  // 0.310 (macos.management-worker): a Mac's signed worker, only when one has polled.
  const mw = ep.macosWorker as { state: string; version: string | null; detail: string } | null | undefined;
  if (mw) {
    const current = mw.state === 'current';
    items.push({
      key: 'macos-worker', tone: current ? 'ok' : 'warning', icon: current ? ShieldCheck : AlertTriangle,
      label: current ? 'macOS worker current' : mw.state === 'stale' ? 'macOS worker not checking in' : 'macOS worker out of date',
      detail: mw.version ? `v${mw.version}` : undefined, title: mw.detail, href: '/docs/updates',
    });
  }
  // 0.313 (dm.linux-worker-update-console): a Linux computer's signed worker, only when one has polled; the Agent card has its last self-update.
  const lw = ep.linuxWorker as { state: string; version: string | null; detail: string; lastUpdate: { phase: string; text: string } | null } | null | undefined;
  if (lw) {
    const current = lw.state === 'current';
    items.push({
      key: 'linux-worker', tone: current ? 'ok' : 'warning', icon: current ? ShieldCheck : AlertTriangle,
      label: current ? 'Linux worker current' : lw.state === 'stale' ? 'Linux worker not checking in' : 'Linux worker out of date',
      detail: lw.version ? `v${lw.version}` : undefined, title: lw.lastUpdate ? `${lw.detail} Last self-update: ${lw.lastUpdate.text}` : lw.detail, tab: 'overview',
    });
  }
  return items;
}

/** What the "Agent out of date" chip does (0.37): the header's upgrade or update, through its own dialog. */
export interface AgentChipAction { run: () => void; title: string }

export function DeviceHeader({
  ep, mon, patches, inventory, onOpenTab, actions, agentAction,
}: {
  ep: Record<string, unknown>;
  mon: { data?: MonitoringView; isError: boolean };
  patches: { data?: Patches; isError: boolean };
  inventory: InventoryPayload | undefined;
  onOpenTab: (t: WorkspaceTab) => void;
  actions: React.ReactNode;
  agentAction?: AgentChipAction;
}) {
  const status = deviceStatus(ep);
  const customer = ep.customer as { id: string; name: string } | null;
  const site = ep.site as { id: string; name: string } | null;
  const lastSeen = (ep.lastSeenAt as string | null) ?? null;
  const lastSeenStale = !!lastSeen && isStale(lastSeen, HEARTBEAT_STALE_MS);
  const items = attentionItems(ep, mon, patches, inventory, agentAction);

  return (
    <div className="space-y-2" data-testid="device-header">
      {/* 0.88 (P1-2, F-7): one row for who and where — name, status, customer,
          site, last seen — wrapping only where the window is narrow. */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1" data-testid="device-identity">
        <div className="flex min-w-0 items-center gap-0.5">
          <h1 className="text-xl font-semibold text-foreground break-words sm:text-2xl">{ep.name as string}</h1>
          <RenameDevice endpointId={ep.id as string} ep={ep} />
          <FavoriteButton kind="device" refId={ep.id as string} label={ep.name as string} compact />
        </div>
        <dl className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground">
          <div className="flex items-center gap-1.5" data-testid="device-status">
            <dt className="sr-only">Status</dt>
            <span className={cn('inline-block h-2.5 w-2.5 rounded-full shrink-0', STATUS_DOT[status.tone])} aria-hidden="true" />
            <dd className="text-foreground font-medium" title={status.detail ?? undefined}>{status.label}</dd>
          </div>
          <div className="flex items-center gap-1"><dt>Customer</dt><dd className="text-foreground">{customer?.name ?? '—'}</dd></div>
          <div className="flex items-center gap-1"><dt>Site</dt><dd className="text-foreground">{site?.name ?? '—'}</dd></div>
          <div className="flex items-center gap-1">
            <dt>Last seen</dt>
            <dd className="text-foreground" title={lastSeen ? formatDate(lastSeen) : undefined}>
              {ago(lastSeen)}
              {lastSeenStale && status.tone !== 'offline' && (
                <span className="ml-1.5 rounded border border-status-warning-base/40 bg-status-warning-soft px-1 text-xs text-status-warning">stale</span>
              )}
            </dd>
          </div>
          {typeof ep.hostname === 'string' && ep.hostname && ep.hostname !== ep.name && (
            <div className="flex items-center gap-1"><dt>Hostname</dt><dd className="font-mono text-xs text-foreground">{ep.hostname}</dd></div>
          )}
        </dl>
      </div>
      {typeof ep.description === 'string' && ep.description && (
        <p className="text-sm text-muted-foreground whitespace-pre-wrap break-words" data-testid="device-description">{ep.description}</p>
      )}
      {status.detail && <p className="text-xs text-muted-foreground" data-testid="device-status-detail">{status.detail}</p>}
      {actions}

      {/* On a phone the chips are one row that scrolls sideways (each is a
          button or link, so the row is reachable by keyboard); wider, they wrap. */}
      <div className="-mx-1 flex gap-1.5 overflow-x-auto px-1 pb-0.5 sm:flex-wrap sm:overflow-visible" aria-label="Needs attention" role="group" data-testid="attention-strip">
        {items.map((i) => <Chip key={i.key} item={i} onOpen={onOpenTab} />)}
      </div>
    </div>
  );
}

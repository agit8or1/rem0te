'use client';
import { agentVersionTitle, shownAgentVersion, type AgentVersionView } from '@/lib/agent-version';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { clientUpdatesApi, endpointsApi } from '@/lib/api-client';
import { HOLD_LABEL, type EndpointPolicy } from '@/lib/client-updates';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent } from '@/components/ui/card';
import { CardHeading } from './card-heading';
import { WarrantyCard } from './warranty-card';
import { DeviceSecretRotation, type SecretRotationState } from './device-secret-rotation';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { updateSourceLabel, updateSourcePhrase } from '@/lib/platform-wording';
import { MeterGauge } from '@/components/common/gauge';
import {
  Cpu, HardDrive, MemoryStick, Network, PackageCheck, RefreshCw,
  User, Server, AlertTriangle, ChevronDown, ChevronRight, Info, Download, Gauge, Printer as PrinterIcon,
} from 'lucide-react';
import { StatusBadge, type Tone } from '@/components/common/status-badge';

/**
 * What a managed computer has reported about itself.
 *
 * Every value here came off the endpoint on a heartbeat, which has two
 * consequences the UI has to be honest about: it can be a few minutes old, and
 * for a machine whose installer predates the agent secret there is none of it
 * at all. Both of those say so on screen rather than rendering as zeros or
 * dashes that look like real answers.
 */

export interface Disk {
  drive: string;
  label: string | null;
  fsType: string | null;
  totalBytes: number | null;
  freeBytes: number | null;
}
export interface Gpu { name: string; driverVersion: string | null; resolution: string | null }
export interface Nic {
  name: string; mac: string | null; ipv4: string | null;
  gateway: string | null; dhcp: boolean | null;
}
/** 0.240 (dm.printer-inventory): one print queue, configuration only. */
export interface Printer {
  name: string; driver: string | null; port: string | null;
  shared: boolean | null; isDefault: boolean | null; network: boolean | null;
  status: 'idle' | 'printing' | 'warming_up' | 'stopped' | 'offline' | 'disabled' | 'other' | 'unknown';
}
/** 0.311 (dm.printer-inventory-per-user): one signed-in account's own printer connections and default, configuration only. */
export interface UserPrinters { sid: string; account: string | null; connections: { server: string; name: string }[]; defaultPrinter: string | null }
export interface PendingUpdate {
  title: string; kb: string | null; severity: string | null; sizeBytes: number | null;
}

export interface Inventory {
  manufacturer: string | null; model: string | null; serialNumber: string | null;
  chassisType: string | null; biosVersion: string | null; biosDate: string | null;
  osCaption: string | null; osBuild: string | null; osArch: string | null;
  osInstalledAt: string | null; domain: string | null; timezone: string | null;
  cpuModel: string | null; cpuCores: number | null; cpuThreads: number | null; cpuMhz: number | null;
  memoryTotalMb: number | null; memoryFreeMb: number | null;
  disks: Disk[] | null; gpus: Gpu[] | null; networks: Nic[] | null;
  /** 0.240: null when never reported (an older agent, or a spooler that did not answer). */
  printers?: Printer[] | null; printersCollectedAt?: string | null;
  /** 0.311: per signed-in account; null when never reported. */
  userPrinters?: UserPrinters[] | null;
  loggedOnUser: string | null; lastBootAt: string | null; uptimeSeconds: number | null;
  cpuLoadPercent: number | null; liveSampledAt: string | null;
  systemDiskTotalMb: number | null; systemDiskFreeMb: number | null;
  pendingUpdates: PendingUpdate[] | null; pendingUpdateCount: number | null;
  rebootRequired: boolean | null; updatesCheckedAt: string | null;
  collectedAt: string | null;
}

export interface InventoryPayload {
  inventory: Inventory | null;
  rustdesk: {
    installedVersion: string | null; stagedVersion: string | null; stagedAt: string | null;
    stagedSource?: 'manual' | 'policy' | null; stagedHoldReason?: string | null;
    /** 0.210 (§205): staged on a read-only standard agent, never delivered. */
    stagedNotDelivered?: boolean;
  };
  /** 0.210 (§205): staged work this computer's standard agent is never handed. */
  standardAgent?: { readOnly: boolean; notDelivered: ('rustdesk_update' | 'reinstall' | 'rotation')[]; text: string | null };
  // The Rem0te agent, as distinct from the RustDesk client: this is the one
  // that decides whether the machine can collect anything at all.
  agent: {
    /** The recorded label. */
    version: string | null;
    /** What to show (0.70.1); absent from an older API. */
    versionView?: AgentVersionView | null;
    server: string;
    /** The version the agent contract actually requires — not the server's. */
    required: string;
    outdated: boolean;
    reinstallPending: boolean;
    reinstallDispatched: boolean;
    reinstallNotDelivered?: boolean;
  };
  agentBound: boolean;
  // Heartbeats are arriving with a secret the server does not hold.
  secretMismatch: {
    firstSeenAt: string | null; lastSeenAt: string; fromIp: string | null;
    conflict: boolean; acceptable: boolean;
  } | null;
  /** 0.201.0 (§198): device-secret rotation; absent from an older API, null with no secret bound. */
  secretRotation?: SecretRotationState | null;
  commands: {
    id: string; type: string; status: string; error: string | null;
    requestedById: string | null; createdAt: string; completedAt: string | null;
  }[];
}

// --- Formatting -------------------------------------------------------------

function bytes(n: number | null | undefined) {
  if (n === null || n === undefined) return '—';
  if (n === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  return `${(n / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function mb(n: number | null | undefined) {
  if (n === null || n === undefined) return '—';
  return bytes(n * 1024 * 1024);
}

/**
 * Uptime as a person would say it.
 *
 * `formatDuration` in lib/utils tops out at hours, which is the wrong unit for
 * a server that has been up since March — "4128h 12m" is not an answer anybody
 * reads.
 */
function uptime(seconds: number | null | undefined) {
  if (seconds === null || seconds === undefined) return '—';
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

/** How long ago, for a value whose age is the point. */
function ago(at: string | null | undefined) {
  if (!at) return 'never';
  const ms = Date.now() - new Date(at).getTime();
  if (ms < 0) return 'just now';
  const m = Math.floor(ms / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4">
      <span className="text-muted-foreground shrink-0">{label}</span>
      <span className="text-right min-w-0 break-words">{children}</span>
    </div>
  );
}

/** A used/total bar. Amber past 80%, red past 92% — the thresholds at which a
 *  full disk stops being trivia and starts being the reason for the ticket. */
function UsageBar({ used, total }: { used: number; total: number }) {
  if (!total) return null;
  const pct = Math.min(100, Math.max(0, (used / total) * 100));
  const tone =
    pct >= 92 ? 'bg-status-critical-base' : pct >= 80 ? 'bg-status-warning-base' : 'bg-primary';
  return (
    <div className="h-1.5 w-full rounded-full bg-muted overflow-hidden">
      <div className={`h-full rounded-full ${tone}`} style={{ width: `${pct}%` }} />
    </div>
  );
}

// --- Cards ------------------------------------------------------------------

function SectionCard({
  title, icon, children, aside, className,
}: {
  title: string;
  icon: React.ComponentType<{ className?: string }>;
  children: React.ReactNode;
  aside?: React.ReactNode;
  className?: string;
}) {
  return (
    <Card className={className}>
      <CardHeading title={title} icon={icon} aside={aside} />
      <CardContent className="space-y-2.5 text-sm">{children}</CardContent>
    </Card>
  );
}

/**
 * Which automatic client-update policy governs this computer, and why (0.35):
 * a device group's (the lowest priority number among its groups that have
 * one), its site's override, or its business's. Decided by the API
 * (client-updates/policy.ts resolvePolicy); this only says it.
 */
function ClientUpdatePolicyRow({ endpointId }: { endpointId: string }) {
  const { data, isError } = useQuery<EndpointPolicy>({
    queryKey: ['client-update-endpoint-policy', endpointId],
    queryFn: () => clientUpdatesApi.endpointPolicy(endpointId).then((r) => r.data?.data as EndpointPolicy),
    retry: false,
  });
  if (isError || !data) return null;
  const p = data.policy;
  const where = !p ? 'None' : p.scope === 'group' ? `Group ${p.group?.name ?? ''} (priority ${p.priority ?? '—'})` : p.scope === 'site' ? `Site ${p.site?.name ?? ''} override` : 'Customer policy';
  return (
    <Row label="Client-update policy">
      <span className="text-xs" data-testid="client-update-policy">{where}{p ? ` — ${p.enabled ? 'on' : 'off'}` : ''}</span>
      <div className="text-xs text-muted-foreground">{data.text}</div>
    </Row>
  );
}

function UpdatesCard({ data, platform, onOpenPatches, endpointId }: { data: InventoryPayload; platform: unknown; onOpenPatches?: () => void; endpointId: string }) {
  const [open, setOpen] = useState(false);
  const inv = data.inventory;
  const count = inv?.pendingUpdateCount ?? null;
  const list = inv?.pendingUpdates ?? [];

  return (
    <SectionCard
      title="Updates"
      icon={PackageCheck}
      // The seventh card of a two-column grid: across both columns, so the
      // grid ends square instead of with half a row empty (0.50.4).
      className="lg:col-span-2"
      aside={
        count !== null && count > 0 ? (
          <Badge variant="destructive" className="text-xs">{count} pending</Badge>
        ) : count === 0 ? (
          <Badge variant="secondary" className="text-xs">Up to date</Badge>
        ) : null
      }
    >
      <div className="grid grid-cols-1 gap-x-8 gap-y-2.5 lg:grid-cols-2">
      <div className="min-w-0 space-y-2.5">
      <Row label={updateSourceLabel(platform)}>
        {count === null ? (
          <span className="text-muted-foreground">Not checked yet</span>
        ) : count === 0 ? (
          'No pending updates'
        ) : (
          `${count} pending`
        )}
      </Row>
      <Row label="Last checked">
        {inv?.updatesCheckedAt ? (
          <span title={formatDate(inv.updatesCheckedAt)}>{ago(inv.updatesCheckedAt)}</span>
        ) : (
          '—'
        )}
      </Row>
      {inv?.rebootRequired && (
        <div className="flex items-start gap-2 rounded-md border border-status-warning-base/40 bg-status-warning-soft p-2 text-xs">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-status-warning mt-0.5" />
          <span>
            This device is waiting on a restart to finish installing updates.
          </span>
        </div>
      )}

      </div>

      {/* Three different things can be out of date on a managed machine and
          confusing them wastes time, so each is named rather than merged. */}
      <div className="min-w-0 pt-2.5 border-t space-y-2.5 lg:pt-0 lg:border-t-0 lg:border-l lg:pl-8">
        <Row label="Rem0te agent">
          {shownAgentVersion(data.agent.versionView, data.agent.version) ? (
            <>
              <span className="font-mono text-xs" title={agentVersionTitle(data.agent.versionView)}>v{shownAgentVersion(data.agent.versionView, data.agent.version)}</span>
              {/* Only when it actually falls short of what the server asks of
                  it. An agent behind the platform version but at or above the
                  contract needs nothing, and saying otherwise sends people
                  reinstalling a fleet for no reason. */}
              {data.agent.outdated && (
                <div className="text-xs text-status-warning">
                  needs v{data.agent.required} or later
                </div>
              )}
            </>
          ) : (
            <>
              <span className="text-muted-foreground">Not reported</span>
              <div className="text-xs text-status-warning">
                predates v0.14.0 — cannot collect
              </div>
            </>
          )}
        </Row>
        <Row label="RustDesk client">
          {data.rustdesk.installedVersion ? (
            <span className="font-mono text-xs">v{data.rustdesk.installedVersion}</span>
          ) : (
            <span className="text-muted-foreground">Unknown</span>
          )}
        </Row>
        <ClientUpdatePolicyRow endpointId={endpointId} />
        {data.rustdesk.stagedVersion && (
          <Row label="Upgrade staged">
            <span className="font-mono text-xs">
              v{data.rustdesk.stagedVersion}
            </span>
            {data.rustdesk.stagedNotDelivered ? (
              <div className="text-xs text-status-warning" data-testid="staged-update-not-delivered">
                Not delivered: standard agent, migrate to the signed agent.
              </div>
            ) : <div className="text-xs text-muted-foreground">
              {data.rustdesk.stagedSource === 'policy'
                ? `automatic — applies inside its update policy's window${data.rustdesk.stagedHoldReason ? ` (waiting: ${HOLD_LABEL[data.rustdesk.stagedHoldReason] ?? data.rustdesk.stagedHoldReason})` : ''}`
                : 'applies on the next heartbeat'}
            </div>}
          </Row>
        )}
      </div>
      </div>

      {/* The count is a summary; the Patches tab has the scan's evidence, its
          age, who manages patching here, and the update list. */}
      {onOpenPatches && (
        <div className="pt-1">
          <Button size="sm" variant="outline" className="h-7 text-xs" onClick={onOpenPatches} data-testid="updates-open-patches">
            {count !== null && count > 0 ? `Review the ${count} pending on Patches` : 'Open Patches'}
          </Button>
        </div>
      )}

      {list.length > 0 && (
        <div className="pt-1">
          <button
            onClick={() => setOpen((o) => !o)}
            className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground transition-colors"
          >
            {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
            {open ? 'Hide' : 'Show'} the {list.length} pending update{list.length === 1 ? '' : 's'}
          </button>
          {open && (
            <ul className="mt-2 space-y-1.5">
              {list.map((u, i) => (
                <li key={`${u.kb ?? 'kb'}-${i}`} className="text-xs leading-snug">
                  <div className="break-words">{u.title}</div>
                  <div className="text-muted-foreground">
                    {[u.kb, u.severity, u.sizeBytes ? bytes(u.sizeBytes) : null]
                      .filter(Boolean)
                      .join(' · ') || '—'}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </SectionCard>
  );
}

// --- The tab ----------------------------------------------------------------

export function EndpointSpecs({
  endpointId,
  endpoint,
  onOpenPatches,
}: {
  endpointId: string;
  endpoint: Record<string, unknown>;
  /** When given, the Updates card links to the Patches tab (0.31). */
  onOpenPatches?: () => void;
}) {
  const { toast } = useToast();
  const qc = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ['endpoint-inventory', endpointId],
    queryFn: () =>
      endpointsApi.inventory(endpointId).then((r) => r.data?.data as InventoryPayload),
    // A collection lands on a heartbeat, not on a click, so the page keeps
    // looking rather than leaving someone staring at stale cards after they
    // pressed Refresh.
    refetchInterval: 30_000,
  });

  const reinstall = useMutation({
    mutationFn: () => endpointsApi.reinstallAgent(endpointId),
    onSuccess: () => {
      toast({
        title: 'Reinstall queued',
        description:
          'The installer re-runs on this device at its next heartbeat. It keeps the server ' +
          'config, password and enrolment — it replaces the agent and pulls the current client.',
      });
      qc.invalidateQueries({ queryKey: ['endpoint-inventory', endpointId] });
    },
    onError: (e: unknown) => {
      // The server refuses this for a machine that has never authenticated,
      // and the reason is the actionable part — show it rather than a generic
      // failure the operator cannot do anything with.
      const message =
        (e as { response?: { data?: { message?: string } } })?.response?.data?.message ??
        'Could not queue the reinstall';
      toast({ title: 'Cannot reinstall from here', description: message, variant: 'destructive' });
    },
  });

  const acceptSecret = useMutation({
    mutationFn: () => endpointsApi.acceptDeviceSecret(endpointId),
    onSuccess: () => {
      toast({
        title: 'Device secret accepted',
        description: 'This device reports in again on its next heartbeat — up to about three minutes.',
      });
      qc.invalidateQueries({ queryKey: ['endpoint-inventory', endpointId] });
      qc.invalidateQueries({ queryKey: ['endpoint', endpointId] });
    },
    onError: (e: unknown) => {
      const message =
        (e as { response?: { data?: { message?: string } } })?.response?.data?.message ??
        'Could not accept the device secret';
      toast({ title: 'Not accepted', description: message, variant: 'destructive' });
    },
  });

  const refresh = useMutation({
    mutationFn: () => endpointsApi.refreshInventory(endpointId),
    onSuccess: () => {
      toast({
        title: 'Queued',
        description:
          `This device collects its specs and checks ${updateSourcePhrase(endpoint.platform)} on its next heartbeat — up to about three minutes.`,
      });
      qc.invalidateQueries({ queryKey: ['endpoint-inventory', endpointId] });
    },
    onError: () =>
      toast({ title: 'Error', description: 'Could not queue the refresh', variant: 'destructive' }),
  });

  if (isLoading) return <p className="text-sm text-muted-foreground">Loading…</p>;

  const inv = data?.inventory ?? null;
  const pendingCollection = (data?.commands ?? []).some(
    (c) =>
      (c.status === 'PENDING' || c.status === 'DISPATCHED') &&
      (c.type === 'INVENTORY_REFRESH' || c.type === 'UPDATE_SCAN'),
  );

  // Decided by the server against the agent contract, not by comparing with
  // the platform version here. An agent newer than the contract is the normal
  // case, not a problem — comparing against the server's own version flagged
  // every machine in the fleet on every release.
  const agentOutdated = !!data?.agent.outdated;

  const memTotal = inv?.memoryTotalMb ?? null;
  const memFree = inv?.memoryFreeMb ?? null;
  const sysDiskTotal = inv?.systemDiskTotalMb ?? null;
  const sysDiskFree = inv?.systemDiskFreeMb ?? null;

  return (
    <div className="space-y-4">
      {/* Why there is nothing to show. An endpoint enrolled before device
          secrets existed reports liveness and nothing else — the server
          refuses to write anything it says until its installer is re-run — and
          that is invisible without saying so. */}
      {data && !data.agentBound && (
        <div className="flex items-start gap-2 rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 text-sm">
          <AlertTriangle className="h-4 w-4 shrink-0 text-status-warning mt-0.5" />
          <div>
            <div className="font-medium">This device cannot report its specs yet</div>
            <p className="text-muted-foreground text-xs mt-0.5">
              It enrolled before per-device secrets existed, so nothing it sends is
              trusted beyond an online check. Re-run the installer on it from an
              enrollment link made for this device, and everything below fills in on
              the next heartbeat.
            </p>
            <a
              className="text-xs font-medium underline underline-offset-2 mt-1 inline-block"
              href={`/endpoints/enroll?endpointId=${encodeURIComponent(endpointId)}${
                typeof endpoint.customerId === 'string' ? `&businessId=${encodeURIComponent(endpoint.customerId)}` : ''
              }`}
            >
              Make an enrollment link for this device
            </a>
          </div>
        </div>
      )}

      {/* The machine is alive and calling in, but with a device secret the
          server does not hold — so it shows offline and ignores every
          request, including updates. */}
      {data?.secretMismatch && (
        <div className="flex items-start gap-2 rounded-md border border-status-critical-base/40 bg-status-critical-soft p-3 text-sm">
          <AlertTriangle className="h-4 w-4 shrink-0 text-status-critical mt-0.5" />
          <div className="space-y-1">
            <div className="font-medium">This device is calling in with a new device secret</div>
            <p className="text-muted-foreground text-xs">
              Its heartbeats are being refused, so it shows offline and ignores updates and
              refreshes. This usually means its installer re-ran and lost the old secret.
              Last heartbeat {ago(data.secretMismatch.lastSeenAt)}
              {data.secretMismatch.fromIp ? ` from ${data.secretMismatch.fromIp}` : ''}.
              Accept it only if that address is where this device really is.
            </p>
            {data.secretMismatch.conflict ? (
              <p className="text-xs font-medium text-status-critical">
                More than one new secret has been offered for this RustDesk ID, so neither can be
                accepted. Re-run the installer on the device from an enrollment link made for it.
              </p>
            ) : !data.secretMismatch.acceptable ? (
              <p className="text-xs text-muted-foreground">
                Not seen in the last 15 minutes. Turn the device on and wait for its next heartbeat.
              </p>
            ) : null}
            <Button
              size="sm"
              variant="outline"
              className="mt-1"
              onClick={() => acceptSecret.mutate()}
              disabled={!data.secretMismatch.acceptable || acceptSecret.isPending}
            >
              Accept this device
            </Button>
          </div>
        </div>
      )}

      {data?.secretRotation && (
        <DeviceSecretRotation endpointId={endpointId} state={data.secretRotation} ago={ago} />
      )}

      {data?.agentBound && !inv?.collectedAt && (
        <div className="flex items-start gap-2 rounded-md border bg-muted/40 p-3 text-sm">
          <Info className="h-4 w-4 shrink-0 text-muted-foreground mt-0.5" />
          <div>
            <div className="font-medium">Specs have not been collected yet</div>
            <p className="text-muted-foreground text-xs mt-0.5">
              {agentOutdated
                ? 'This device’s agent is older than v0.14.0 and cannot collect specs. Use Reinstall agent below — it keeps every setting and replaces the agent.'
                : 'The first pass runs on this device’s next heartbeat, up to about three minutes away.'}
            </p>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-muted-foreground">
          {inv?.collectedAt
            ? `Collected ${ago(inv.collectedAt)}`
            : 'Nothing collected yet'}
          {pendingCollection && ' · a refresh is queued for the next heartbeat'}
        </p>
        <div className="flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() => refresh.mutate()}
            disabled={refresh.isPending || pendingCollection}
          >
            <RefreshCw className={`h-3 w-3 mr-1 ${refresh.isPending ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          {/* Offered whenever the agent is not the server's version, and as a
              repair otherwise. Left enabled for an unbound machine on purpose:
              the server's refusal explains what to do, which is more use than
              a disabled button with no reason. */}
          <Button
            size="sm"
            variant={agentOutdated ? 'default' : 'outline'}
            onClick={() => reinstall.mutate()}
            disabled={reinstall.isPending || data?.agent.reinstallPending}
          >
            <Download className={`h-3 w-3 mr-1 ${reinstall.isPending ? 'animate-pulse' : ''}`} />
            {data?.agent.reinstallNotDelivered ? 'Reinstall not delivered' : data?.agent.reinstallPending ? 'Reinstall queued' : 'Reinstall agent'}
          </Button>
        </div>
        {/* 0.210 (§205): staged work a standard agent is never handed, by name. */}
        {!!data?.standardAgent?.notDelivered.length && (
          <p className="mt-2 text-xs text-status-warning" data-testid="standard-agent-not-delivered">
            {data.standardAgent.notDelivered.map((k) => ({ rustdesk_update: 'RustDesk update', reinstall: 'Reinstall', rotation: 'Password rotation' }[k])).join(', ')}
            {' '}staged here: not delivered. {data.standardAgent.text}
            {data.standardAgent.notDelivered.includes('rotation') && ' The current password keeps working until the device is migrated or the password is changed on it.'}
          </p>
        )}
      </div>

      {/* Resources first. It is what someone opens this page to see, and it is
          the only part of it that is minutes rather than hours old. */}
      <SectionCard
        title="Resources"
        icon={Gauge}
        aside={
          <span className="text-xs text-muted-foreground">
            {inv?.liveSampledAt ? `sampled ${ago(inv.liveSampledAt)}` : 'not sampled yet'}
          </span>
        }
      >
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-1">
          <MeterGauge
            label="CPU"
            percent={inv?.cpuLoadPercent ?? null}
            detail={inv?.cpuCores ? `${inv.cpuCores} cores · ${inv.cpuThreads ?? '?'} threads` : undefined}
            unknown={agentOutdated ? 'Needs a newer agent' : 'Awaiting first sample'}
          />
          <MeterGauge
            label="Memory"
            percent={memTotal && memFree !== null ? ((memTotal - memFree) / memTotal) * 100 : null}
            detail={
              memTotal && memFree !== null
                ? `${mb(memTotal - memFree)} of ${mb(memTotal)}`
                : undefined
            }
            unknown={agentOutdated ? 'Needs a newer agent' : 'Awaiting first sample'}
          />
          <MeterGauge
            label="System disk"
            percent={
              sysDiskTotal && sysDiskFree !== null
                ? ((sysDiskTotal - sysDiskFree) / sysDiskTotal) * 100
                : null
            }
            detail={
              sysDiskTotal && sysDiskFree !== null
                ? `${mb(sysDiskFree)} free of ${mb(sysDiskTotal)}`
                : undefined
            }
            unknown={agentOutdated ? 'Needs a newer agent' : 'Awaiting first sample'}
          />
        </div>
      </SectionCard>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard title="System" icon={Server}>
          <Row label="Operating system">
            {inv?.osCaption ?? (endpoint.osVersion as string) ?? '—'}
          </Row>
          <Row label="Build">{inv?.osBuild ?? '—'}</Row>
          <Row label="Architecture">{inv?.osArch ?? '—'}</Row>
          <Row label="Installed">
            {inv?.osInstalledAt ? formatDate(inv.osInstalledAt) : '—'}
          </Row>
          <Row label="Domain / workgroup">{inv?.domain ?? '—'}</Row>
          <Row label="Time zone">{inv?.timezone ?? '—'}</Row>
          <Row label="RustDesk ID">
            <span className="font-mono text-xs">
              {((endpoint.rustdeskNode as { rustdeskId?: string } | null)?.rustdeskId) ??
                'Not enrolled'}
            </span>
          </Row>
          <Row label="Last seen">{formatDate(endpoint.lastSeenAt as string)}</Row>
        </SectionCard>

        <SectionCard title="Session" icon={User}>
          <Row label="Signed in">
            {inv?.loggedOnUser ? (
              <span className="font-mono text-xs">{inv.loggedOnUser}</span>
            ) : inv?.collectedAt || inv?.lastBootAt ? (
              <span className="text-muted-foreground">Nobody at the console</span>
            ) : (
              '—'
            )}
          </Row>
          <Row label="Uptime">{uptime(inv?.uptimeSeconds)}</Row>
          <Row label="Last boot">{inv?.lastBootAt ? formatDate(inv.lastBootAt) : '—'}</Row>
          {/* The address the server saw the heartbeat come from (no agent reports
              one), so for a computer behind a router it is the public WAN address.
              LAN addresses are per adapter, under Network. */}
          <Row label="Public (WAN) IP">
            <span
              className="font-mono text-xs"
              title="The address this device's heartbeat reached the server from. LAN addresses are listed per adapter under Network."
            >
              {(endpoint.ipAddress as string) ?? '—'}
            </span>
          </Row>
        </SectionCard>

        <SectionCard title="Hardware" icon={Cpu}>
          <Row label="Manufacturer">{inv?.manufacturer ?? '—'}</Row>
          <Row label="Model">{inv?.model ?? '—'}</Row>
          <Row label="Form factor">{inv?.chassisType ?? '—'}</Row>
          <Row label="Serial number">
            <span className="font-mono text-xs">{inv?.serialNumber ?? '—'}</span>
          </Row>
          <Row label="Processor">{inv?.cpuModel ?? '—'}</Row>
          <Row label="Cores / threads">
            {inv?.cpuCores ? `${inv.cpuCores} / ${inv.cpuThreads ?? '?'}` : '—'}
            {inv?.cpuMhz ? ` · ${(inv.cpuMhz / 1000).toFixed(2)} GHz` : ''}
          </Row>
          <Row label="BIOS">
            {inv?.biosVersion ?? '—'}
            {inv?.biosDate && (
              <div className="text-xs text-muted-foreground">
                {formatDate(inv.biosDate)}
              </div>
            )}
          </Row>
          {(inv?.gpus ?? []).length > 0 && (
            <Row label="Graphics">
              <div className="space-y-0.5">
                {(inv?.gpus ?? []).map((g, i) => (
                  <div key={`${g.name}-${i}`} className="text-xs">
                    {g.name}
                    {g.resolution && (
                      <span className="text-muted-foreground"> · {g.resolution}</span>
                    )}
                  </div>
                ))}
              </div>
            </Row>
          )}
        </SectionCard>

        <WarrantyCard endpointId={endpointId} />

        <SectionCard
          title="Memory"
          icon={MemoryStick}
          aside={
            memTotal ? (
              <span className="text-xs text-muted-foreground">{mb(memTotal)}</span>
            ) : null
          }
        >
          {memTotal ? (
            <>
              <UsageBar used={memTotal - (memFree ?? 0)} total={memTotal} />
              <Row label="In use">
                {memFree !== null ? mb(memTotal - memFree) : '—'}
              </Row>
              <Row label="Available">{mb(memFree)}</Row>
              <Row label="Installed">{mb(memTotal)}</Row>
              {/* Memory now arrives on every heartbeat, not with the six-hourly
                  pass, so this reads minutes old rather than hours. The
                  Resources card above is the live view; this card is the
                  installed-capacity detail. */}
              <p className="text-xs text-muted-foreground pt-1">
                Free memory as of {inv?.liveSampledAt ? ago(inv.liveSampledAt) : 'the last sample'}.
              </p>
            </>
          ) : (
            <p className="text-muted-foreground">Not collected yet.</p>
          )}
        </SectionCard>

        <SectionCard title="Storage" icon={HardDrive}>
          {(inv?.disks ?? []).length === 0 ? (
            <p className="text-muted-foreground">Not collected yet.</p>
          ) : (
            <div className="space-y-3">
              {(inv?.disks ?? []).map((d) => {
                const total = d.totalBytes ?? 0;
                const free = d.freeBytes ?? 0;
                return (
                  <div key={d.drive} className="space-y-1">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="font-mono text-xs">
                        {d.drive}
                        {d.label ? ` ${d.label}` : ''}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {bytes(free)} free of {bytes(total)}
                      </span>
                    </div>
                    <UsageBar used={total - free} total={total} />
                    {d.fsType && (
                      <div className="text-xs text-muted-foreground">{d.fsType}</div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </SectionCard>

        <SectionCard title="Network" icon={Network}>
          {(inv?.networks ?? []).length === 0 ? (
            <p className="text-muted-foreground">Not collected yet.</p>
          ) : (
            <div className="space-y-3">
              {(inv?.networks ?? []).map((n, i) => (
                <div key={`${n.mac ?? n.name}-${i}`} className="space-y-0.5">
                  <div className="text-xs break-words">{n.name}</div>
                  <div className="font-mono text-xs text-muted-foreground">
                    {[n.ipv4, n.mac, n.gateway && `gw ${n.gateway}`]
                      .filter(Boolean)
                      .join(' · ') || '—'}
                    {n.dhcp !== null && (n.dhcp ? ' · DHCP' : ' · static')}
                  </div>
                </div>
              ))}
            </div>
          )}
        </SectionCard>

        {Array.isArray(inv?.printers) && <PrintersCard printers={inv.printers} users={inv.userPrinters ?? null} at={inv.printersCollectedAt ?? null} windows={/windows/i.test(String(endpoint.platform ?? ''))} />}

        {data && <UpdatesCard data={data} platform={endpoint.platform} onOpenPatches={onOpenPatches} endpointId={endpointId} />}
      </div>
    </div>
  );
}

const PRINTER_STATUS: Record<Printer['status'], { tone: Tone; label: string }> = {
  idle: { tone: 'success', label: 'Ready' },
  printing: { tone: 'info', label: 'Printing' },
  warming_up: { tone: 'pending', label: 'Warming up' },
  stopped: { tone: 'warning', label: 'Stopped' },
  offline: { tone: 'warning', label: 'Offline' },
  disabled: { tone: 'warning', label: 'Disabled' },
  other: { tone: 'unknown', label: 'Other' },
  unknown: { tone: 'unknown', label: 'Unknown' },
};

/**
 * Printers (0.240, dm.printer-inventory): the print queues the computer
 * lists, as of its last inventory pass that could read them. Configuration
 * only; nothing about what was printed is collected. Drawn only once the
 * agent has reported a list, so an older agent shows no empty card.
 */
function PrintersCard({ printers, users, at, windows }: { printers: Printer[]; users: UserPrinters[] | null; at: string | null; windows: boolean }) {
  return (
    <SectionCard title="Printers" icon={PrinterIcon}>
      {printers.length === 0 ? (
        <p className="text-muted-foreground">No printers installed.</p>
      ) : (
        <div className="space-y-3">
          {printers.map((p) => {
            const st = PRINTER_STATUS[p.status] ?? PRINTER_STATUS.unknown;
            return (
              <div key={p.name} className="space-y-0.5">
                <div className="flex items-baseline justify-between gap-2">
                  <span className="text-xs break-words">
                    {p.name}
                    {p.isDefault && <span className="text-muted-foreground">{windows ? ' · default for SYSTEM' : ' · default'}</span>}
                  </span>
                  <StatusBadge tone={st.tone} label={st.label} />
                </div>
                <div className="text-xs text-muted-foreground break-words">
                  {[
                    p.network === null ? null : p.network ? 'Network' : 'Local',
                    p.shared ? 'Shared' : null,
                    p.driver,
                    p.port && `port ${p.port}`,
                  ].filter(Boolean).join(' · ') || '—'}
                </div>
              </div>
            );
          })}
        </div>
      )}
      {windows && users && users.length > 0 && (
        <div className="space-y-2 pt-2" data-testid="user-printers">
          {users.map((u) => (
            <div key={u.sid} className="space-y-0.5">
              <div className="text-xs font-medium break-words">{u.account ?? u.sid}</div>
              {u.connections.length === 0 ? <div className="text-xs text-muted-foreground">No printers connected for this account.</div> : u.connections.map((c) => (
                <div key={`${c.server}\\${c.name}`} className="text-xs break-words">
                  {'\\\\' + c.server + '\\' + c.name}
                  {u.defaultPrinter && u.defaultPrinter.toLowerCase() === `\\\\${c.server}\\${c.name}`.toLowerCase() && <span className="text-muted-foreground"> · default for this account</span>}
                </div>
              ))}
              {u.defaultPrinter && <div className="text-xs text-muted-foreground break-words">Default: {u.defaultPrinter}</div>}
            </div>
          ))}
        </div>
      )}
      {windows && (
        <p className="text-xs text-muted-foreground pt-1">
          {users ? 'Accounts signed in when the inventory ran are listed with the printers they connected for themselves; others are not.' : 'Read by the agent as SYSTEM: printers a person connected for themselves, and each person\'s own default, are not listed.'}
        </p>
      )}
      {at && <p className="text-xs text-muted-foreground pt-1">As of {ago(at)}.</p>}
    </SectionCard>
  );
}

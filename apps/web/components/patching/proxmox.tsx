'use client';

/**
 * Proxmox VE clusters, rolling node maintenance and containers (0.275,
 * §278–§280, pve.console). Everything shown comes from the nodes' signed
 * discoveries; a fact a node could not read is said as not known.
 *
 * A button is drawn only where it can work and says why it cannot be pressed
 * now in the server's own words. Every action asks for a plan its approvers
 * sign (two for a node's maintenance step or reboot, never direct); nothing
 * here changes a node or a container itself. A rolling maintenance halts on
 * any failure and is resumed only by a person, at the same step of the same
 * node.
 */

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { automationApi, proxmoxApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { METHOD_WORDS, STEP_WORDS, backupState, bytesWord, cephWord, maintenanceWord, onlineWord, quorumWord, rolloutState, txnState } from '@/lib/proxmox';
import { Boxes, Server } from 'lucide-react';

const REASON = { required: true, minLength: 3, maxLength: 300 } as const;
const selectClass = 'flex h-9 rounded-md border border-input bg-background px-2 text-sm';

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

interface Refusal { code: string; message: string }
interface NodeRow { name: string; endpointId: string | null; online: boolean | null; inMaintenance: boolean | null; votes: number | null; pveVersion: string | null; discoveredAt: string | null }
interface ClusterSummary {
  id: string; name: string; standalone: boolean; discoveredAt: string; ageMinutes: number; quorate: boolean | null; qdevice: boolean | null;
  votes: { expected: number | null; total: number | null; quorum: number | null } | null;
  ha: { quorum: string | null; unresolved: string[] } | null;
  ceph: { health: string | null; checks: string[]; pgsTotal: number | null; pgsActiveClean: number | null } | null;
  nodes: NodeRow[]; vms: number; containers: number; safety: Record<string, Refusal[]> | null; errors: Refusal[];
  rollout: { id: string; state: string; node: string | null; step: string } | null;
}
interface GuestRow {
  id: string; kind: string; vmid: number; generation: number; name: string; node: string; status: string; template: boolean; lock: string | null;
  unprivileged: boolean | null; missingSince: string | null; movedFrom: string | null; movedAt: string | null; fingerprint: string | null;
  scannedAt: string | null; updates: number | null; method: 'A' | 'B' | null;
}
interface BackupPolicy { schema: string; maxAgeHours: number; requireVerified: boolean; rollouts: boolean; guestInstalls: boolean; snapshotHours: number | null }
interface GuestEvidence {
  kind: string; vmid: number; state: string; words: string; lastBackupAt: string | null; ageHours: number | null; lastBackupStorage: string | null; backups: number | null;
  lastVerification: 'ok' | 'failed' | null; lastVerifiedAt: string | null; snapshots: number | null; lastSnapshotAt: string | null; excludedVolumes: string[]; coveredByJob: boolean | null;
}
interface BackupsView {
  readAt: string | null; complete: boolean | null; gradedAgainstHours: number; policySet: boolean; notCovered: number[] | null; words: string;
  storages: { id: string; type: string; shared: boolean | null; active: boolean | null; availBytes: number | null; totalBytes: number | null; read: boolean }[];
  counts: { fresh: number; stale: number; missing: number; notVerified: number; unknown: number };
  guests: GuestEvidence[];
}
interface ClusterDetail extends ClusterSummary {
  guests: GuestRow[];
  backupPolicy: { policy: BackupPolicy | null; unreadable: boolean; mayEdit: boolean };
  backups: BackupsView;
  rollouts: { id: string; state: string; current: number; step: string; order: string[]; haltCode: string | null; createdAt: string; completedAt: string | null }[];
}
interface RolloutView {
  id: string; state: string; node: string | null; step: string; stepWords: string; stepState: string; stepJobId: string | null; holdReason: string | null;
  soakUntil: string | null; haltCode: string | null; haltReason: string | null; haltedAt: string | null; reason: string;
  events: { at: string; node: string | null; step: string | null; kind: string; jobId?: string | null; detail: string }[];
  nodes: { name: string; done: boolean; current: boolean }[]; unproven: string; blocker: string;
}
interface GuestView extends GuestRow {
  nodeEndpointId: string | null; retiredReason: string | null;
  scan: { pm: string | null; os: string | null; rebootRequired: boolean | null; updates: { name: string; arch: string; installed: string | null; candidate: string; security: boolean | null; kernel: boolean; held: boolean }[] } | null;
  possible: { ok: boolean; code: string | null; reason: string | null };
  txns: { id: string; kind: string; status: string; jobId: string; outcome: string | null; reasonCode: string | null; detail: string | null; createdAt: string; manifestSha256: string | null }[];
  snapshots: { id: string; name: string; status: string; takenAt: string | null; verified: boolean | null; reasonCode: string | null; detail: string | null; createdAt: string }[];
  snapshotPossible: { ok: boolean; code: string | null; reason: string | null };
  /** 0.311 (§317): this container identity's rule and window (scan and preview only). */
  ctPolicy?: { policy: CtPolicyInput; revision: number; ctime: string; scanWindow: string | null; previewWindow: string | null; last: { code: string; message: string | null; at: string | null } | null } | null;
  ctPolicyPossible?: boolean;
}

/** Every cluster of the customer this person sees. */
export function ProxmoxClusters({ businessId }: { businessId: string }) {
  const [open, setOpen] = useState<string | null>(null);
  const { data, isError } = useQuery<{ clusters: ClusterSummary[]; unproven: string; blocker: string }>({
    queryKey: ['proxmox-clusters', businessId], queryFn: () => proxmoxApi.clusters(businessId).then((r) => r.data.data), retry: false, refetchInterval: 60_000,
  });
  if (isError) return <Card data-testid="proxmox-clusters"><CardContent className="pt-4 text-sm text-muted-foreground">The Proxmox VE clusters could not be read.</CardContent></Card>;
  if (!data) return null;
  return (
    <div className="space-y-4" data-testid="proxmox-clusters">
      <p className="text-xs text-muted-foreground" data-testid="proxmox-unproven">{data.unproven} Not yet validated: {data.blocker}.</p>
      {data.clusters.length === 0 ? (
        <Card><CardContent className="pt-4 text-sm text-muted-foreground">
          No Proxmox VE node of this customer has been discovered. Install the Linux management worker on each node (the Linux installer&apos;s --worker option), let it send a signed scan, then ask for a discovery from the node&apos;s device page or here once it is listed.
        </CardContent></Card>
      ) : data.clusters.map((c) => <ClusterCard key={c.id} c={c} businessId={businessId} open={open === c.id} onToggle={() => setOpen(open === c.id ? null : c.id)} />)}
    </div>
  );
}

function ClusterCard({ c, businessId, open, onToggle }: { c: ClusterSummary; businessId: string; open: boolean; onToggle: () => void }) {
  const q = quorumWord(c.quorate, c.standalone);
  const ceph = cephWord(c.ceph);
  return (
    <Card data-testid="proxmox-cluster">
      <CardHeader className="pb-3 flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><Server className="h-4 w-4" />{c.standalone ? `Standalone host ${c.name}` : `Cluster ${c.name}`}</CardTitle>
        <div className="flex flex-wrap gap-2">
          <StatusBadge tone={q.tone} label={q.label} />
          {!c.standalone && <StatusBadge tone={c.qdevice === true ? 'neutral' : c.qdevice === false ? 'neutral' : 'unknown'} label={c.qdevice === true ? 'QDevice' : c.qdevice === false ? 'No QDevice' : 'QDevice not known'} />}
          {ceph && <StatusBadge tone={ceph.tone} label={ceph.label} />}
          {c.ha && <StatusBadge tone={c.ha.quorum === 'ok' && !c.ha.unresolved.length ? 'success' : c.ha.quorum === null ? 'unknown' : 'warning'} label={c.ha.quorum === null ? 'HA not known' : c.ha.unresolved.length ? `HA: ${c.ha.unresolved.length} unresolved` : c.ha.quorum === 'ok' ? 'HA quorum OK' : 'HA quorum lost'} />}
          {c.rollout && <StatusBadge tone={rolloutState(c.rollout.state).tone} label={`Maintenance: ${rolloutState(c.rollout.state).label}`} />}
        </div>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-xs text-muted-foreground">
          Discovered {formatDate(c.discoveredAt)} ({c.ageMinutes} min ago){c.votes ? `; votes ${c.votes.total ?? 'not known'} of ${c.votes.expected ?? 'not known'}, quorum ${c.votes.quorum ?? 'not known'}` : ''}; {c.vms} VM(s), {c.containers} container(s).
          {c.errors.length ? ` The node could not read: ${c.errors.map((e) => e.code.replace(/_/g, ' ')).join(', ')}.` : ''}
        </p>
        <NodeTable c={c} businessId={businessId} />
        <Button size="sm" variant="outline" onClick={onToggle} aria-expanded={open}>{open ? 'Hide guests and maintenance' : 'Guests and maintenance'}</Button>
        {open && <ClusterDetailView id={c.id} />}
      </CardContent>
    </Card>
  );
}

const SCHEDULE_HOURS = [6, 12] as const;

function NodeTable({ c, businessId }: { c: ClusterSummary; businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  // 0.311 (§316, pm.pve-discovery-schedule): a standing schedule of the read-only discovery, approved once by two people.
  const [every, setEvery] = useState<number>(6);
  const schedule = useMutation({
    mutationFn: (b: { n: NodeRow; reason: string }) => automationApi.create({
      businessId, name: `Discover ${b.n.name} every ${every} hours`.slice(0, 120), reason: b.reason, task: { kind: 'pve_discover' },
      targets: { kind: 'computers', endpointIds: [b.n.endpointId!] },
      recurrence: { kind: 'hourly', everyHours: every, minute: 0, windowMinutes: 60, timezone: 'UTC' }, offline: { mode: 'skip_if_offline' }, maxRunsPerOccurrence: 1,
    }),
    onSuccess: () => toast({ title: 'Discovery schedule proposed', description: 'It runs once two approvers approve it on the approval signer, also for a customer in direct mode. Revoke it under Automation → Schedules.' }),
    onError: (e) => toast({ title: 'Not proposed', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const askSchedule = async (n: NodeRow) => {
    const reason = await confirmAsk({ title: `Discover ${n.name} every ${every} hours?`, description: 'A standing schedule of the read-only discovery: once two approvers approve it, each run is signed without asking again, until it expires (90 days) or is revoked. Nothing is changed on the node.', confirmLabel: 'Propose the schedule', reason: { label: 'Reason', hint: 'Shown to the approvers and recorded.', ...REASON } });
    if (reason && n.endpointId) schedule.mutate({ n, reason });
  };
  const discover = useMutation({
    mutationFn: (b: { endpointId: string; reason: string }) => proxmoxApi.discover(b.endpointId, b.reason),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['proxmox-clusters'] }); toast({ title: 'Discovery requested', description: 'It waits for its approver, then for the node.' }); },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const ask = async (n: NodeRow) => {
    const reason = await confirmAsk({ title: `Discover ${n.name}?`, description: 'The node reads its cluster, HA, Ceph and guests and sends the signed discovery. Nothing is changed.', confirmLabel: 'Request discovery', reason: { label: 'Reason', hint: 'Shown to the approver and recorded.', ...REASON } });
    if (reason && n.endpointId) discover.mutate({ endpointId: n.endpointId, reason });
  };
  return (
    <>
    <label className="flex items-center gap-2 text-xs text-muted-foreground">
      Scheduled discovery every
      <select className={selectClass} value={every} onChange={(e) => setEvery(Number(e.target.value))} aria-label="Hours between scheduled discoveries">
        {SCHEDULE_HOURS.map((h) => <option key={h} value={h}>{h} hours</option>)}
      </select>
    </label>
    <ScrollRegion label={`Nodes of ${c.name}`} className="relative overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="text-muted-foreground">
          <tr><th className="py-1 pr-2 font-medium">Node</th><th className="py-1 pr-2 font-medium">State</th><th className="py-1 pr-2 font-medium">HA</th><th className="py-1 pr-2 font-medium">Votes</th><th className="py-1 pr-2 font-medium">Entering maintenance now</th><th className="py-1 font-medium"><span className="sr-only">Discover</span></th></tr>
        </thead>
        <tbody>
          {c.nodes.map((n) => {
            const o = onlineWord(n.online);
            const why = c.safety?.[n.name] ?? null;
            return (
              <tr key={n.name} className="border-t align-top" data-testid="proxmox-node">
                <td className="py-1 pr-2">{n.name}{n.pveVersion ? <div className="text-muted-foreground">Proxmox VE {n.pveVersion}</div> : null}</td>
                <td className="py-1 pr-2"><StatusBadge tone={o.tone} label={o.label} /></td>
                <td className="py-1 pr-2">{maintenanceWord(n.inMaintenance)}</td>
                <td className="py-1 pr-2">{n.votes ?? 'Not known'}</td>
                <td className="py-1 pr-2" data-testid="proxmox-node-safety">{why === null ? 'Not known' : why.length === 0 ? 'Every safety rule passes' : why.map((r) => <div key={r.code}>{r.message}</div>)}</td>
                <td className="py-1">{n.endpointId ? (
                  <span className="flex flex-wrap gap-1">
                    <Button size="sm" variant="outline" onClick={() => ask(n)} disabled={discover.isPending}>Discover</Button>
                    <Button size="sm" variant="outline" onClick={() => askSchedule(n)} disabled={schedule.isPending} data-testid="proxmox-schedule-discovery">Schedule…</Button>
                  </span>
                ) : <span className="text-muted-foreground">No worker on this node</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </ScrollRegion>
    </>
  );
}

function ClusterDetailView({ id }: { id: string }) {
  const { data, isError } = useQuery<ClusterDetail>({ queryKey: ['proxmox-cluster', id], queryFn: () => proxmoxApi.cluster(id).then((r) => r.data.data), retry: false, refetchInterval: 30_000 });
  const [guest, setGuest] = useState<string | null>(null);
  if (isError) return <p className="text-xs text-muted-foreground">The cluster could not be read.</p>;
  if (!data) return null;
  const active = data.rollouts.find((r) => r.state === 'running' || r.state === 'halted');
  return (
    <div className="space-y-4" data-testid="proxmox-cluster-detail">
      {active ? <RolloutPanel id={active.id} /> : <StartRollout c={data} />}
      {data.rollouts.filter((r) => r !== active).length > 0 && (
        <div className="text-xs text-muted-foreground">Earlier: {data.rollouts.filter((r) => r !== active).map((r) => `${formatDate(r.createdAt)} ${rolloutState(r.state).label}${r.haltCode ? ` (${r.haltCode.toLowerCase().replace(/_/g, ' ')})` : ''}`).join('; ')}</div>
      )}
      <BackupPanel c={data} />
      <GuestTable guests={data.guests} onOpen={setGuest} />
      {guest && <GuestPanel id={guest} onClose={() => setGuest(null)} />}
    </div>
  );
}

function StartRollout({ c }: { c: ClusterDetail }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [vmPolicy, setVm] = useState<'migrate' | 'operator'>('migrate');
  const [ctPolicy, setCt] = useState<'migrate_restart' | 'operator'>('operator');
  const [downtime, setDowntime] = useState(false);
  const [reboot, setReboot] = useState<'never' | 'if_required' | 'always'>('if_required');
  const [install, setInstall] = useState(true);
  const [soak, setSoak] = useState(30);
  const order = c.nodes.map((n) => n.name);
  const start = useMutation({
    mutationFn: (reason: string) => proxmoxApi.createRollout(c.id, { reason, policy: { schema: 'rem0te-pve-rollout/1', order, vmPolicy, ctPolicy, downtime, reboot, graceMinutes: 5, soakMinutes: soak, install } }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['proxmox-cluster', c.id] }); qc.invalidateQueries({ queryKey: ['proxmox-clusters'] }); toast({ title: 'Rolling maintenance started', description: 'Its first step waits for two approvers.' }); },
    onError: (e) => toast({ title: 'Not started', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const ask = async () => {
    const reason = await confirmAsk({
      title: `Start a rolling maintenance of ${c.name}?`,
      description: `One node at a time, in the order ${order.join(', ')}: enter maintenance (guests move as chosen), install the node's approved updates, reboot if the policy says so, verify and leave maintenance, soak ${soak} minute(s), then the next node. Each step is a plan two approvers sign. Any failure halts it for a person; it never moves on past a failed node.`,
      confirmLabel: 'Start', destructive: true, reason: { label: 'Reason', hint: 'Shown to the approvers and recorded.', ...REASON },
    });
    if (reason) start.mutate(reason);
  };
  return (
    <div className="rounded-md border p-3 space-y-2" data-testid="proxmox-start-rollout">
      <div className="font-medium text-sm">Rolling maintenance</div>
      <div className="grid gap-2 sm:grid-cols-3 text-xs">
        <div><Label htmlFor={`vm-${c.id}`} className="text-xs">Running VMs not managed by HA</Label>
          <select id={`vm-${c.id}`} className={selectClass} value={vmPolicy} onChange={(e) => setVm(e.target.value as 'migrate')}><option value="migrate">Move them online</option><option value="operator">I move them first</option></select></div>
        <div><Label htmlFor={`ct-${c.id}`} className="text-xs">Running containers not managed by HA</Label>
          <select id={`ct-${c.id}`} className={selectClass} value={ctPolicy} onChange={(e) => setCt(e.target.value as 'operator')}><option value="operator">I move them first</option><option value="migrate_restart">Move them with a restart (downtime)</option></select></div>
        <div><Label htmlFor={`rb-${c.id}`} className="text-xs">Reboot</Label>
          <select id={`rb-${c.id}`} className={selectClass} value={reboot} onChange={(e) => setReboot(e.target.value as 'never')}><option value="if_required">Only when the node says one is required</option><option value="always">Each node (authorized)</option><option value="never">Never</option></select></div>
        <div><Label htmlFor={`soak-${c.id}`} className="text-xs">Soak before the next node (minutes)</Label>
          <select id={`soak-${c.id}`} className={selectClass} value={soak} onChange={(e) => setSoak(Number(e.target.value))}>{[0, 15, 30, 60, 120, 240].map((m) => <option key={m} value={m}>{m}</option>)}</select></div>
        <label className="flex items-center gap-2 min-h-6"><input type="checkbox" className="h-4 w-4" checked={install} onChange={(e) => setInstall(e.target.checked)} />Install the node&apos;s approved updates</label>
        <label className="flex items-center gap-2 min-h-6"><input type="checkbox" className="h-4 w-4" checked={downtime} onChange={(e) => setDowntime(e.target.checked)} />Downtime is authorized</label>
      </div>
      <Button size="sm" onClick={ask} disabled={start.isPending}>Start rolling maintenance</Button>
    </div>
  );
}

function RolloutPanel({ id }: { id: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const { data } = useQuery<RolloutView>({ queryKey: ['proxmox-rollout', id], queryFn: () => proxmoxApi.rollout(id).then((r) => r.data.data), retry: false, refetchInterval: 30_000 });
  const done = () => { qc.invalidateQueries({ queryKey: ['proxmox-rollout', id] }); qc.invalidateQueries({ queryKey: ['proxmox-cluster'] }); qc.invalidateQueries({ queryKey: ['proxmox-clusters'] }); };
  const act = useMutation({
    mutationFn: (b: { what: 'resume' | 'cancel'; note: string }) => (b.what === 'resume' ? proxmoxApi.resume(id, b.note) : proxmoxApi.cancel(id, b.note)),
    onSuccess: (_r, b) => { done(); toast({ title: b.what === 'resume' ? 'Resumed' : 'Canceled' }); },
    onError: (e) => { done(); toast({ title: 'Refused', description: apiMessage(e, 'Refused.'), variant: 'destructive' }); },
  });
  if (!data) return null;
  const st = rolloutState(data.state);
  const ask = async (what: 'resume' | 'cancel') => {
    const note = await confirmAsk({
      title: what === 'resume' ? `Resume at ${data.node} (${STEP_WORDS[data.step] ?? data.step})?` : 'Cancel the rolling maintenance?',
      description: what === 'resume' ? 'The same step of the same node is asked for again, as a new plan its approvers sign. Say what you found and fixed.' : 'The waiting step\'s plan is withdrawn. The node is left as it is: if it is in maintenance mode, take it out on the node.',
      confirmLabel: what === 'resume' ? 'Resume' : 'Cancel maintenance', destructive: what === 'cancel', reason: { label: 'Note', hint: 'Recorded in the audit log.', ...REASON },
    });
    if (note) act.mutate({ what, note });
  };
  return (
    <div className="rounded-md border p-3 space-y-2" data-testid="proxmox-rollout">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-sm">Rolling maintenance</span><StatusBadge tone={st.tone} label={st.label} />
        <span className="text-xs text-muted-foreground">{data.nodes.map((n) => `${n.name}${n.done ? ' (done)' : n.current ? ' (now)' : ''}`).join(' → ')}</span>
      </div>
      <p className="text-xs">Now: {data.node}, {data.stepWords}{data.stepState === 'requested' ? (data.step === 'soak' ? `, soaking until ${data.soakUntil ? formatDate(data.soakUntil) : 'not known'}` : ', waiting for its approvers and the node') : ''}.</p>
      {data.holdReason && <p className="text-xs" data-testid="proxmox-rollout-hold">Waiting: {data.holdReason}</p>}
      {data.state === 'halted' && <p className="text-xs" data-testid="proxmox-rollout-halt"><strong>Halted</strong> ({(data.haltCode ?? '').toLowerCase().replace(/_/g, ' ')}): {data.haltReason}</p>}
      <div className="flex flex-wrap gap-2">
        {data.state === 'halted' && <Button size="sm" onClick={() => ask('resume')} disabled={act.isPending}>Resume</Button>}
        <Button size="sm" variant="outline" onClick={() => ask('cancel')} disabled={act.isPending}>Cancel maintenance</Button>
      </div>
      <ScrollRegion label="Maintenance history" className="relative overflow-x-auto max-h-56">
        <table className="w-full text-left text-xs">
          <thead className="text-muted-foreground"><tr><th className="py-1 pr-2 font-medium">When</th><th className="py-1 pr-2 font-medium">Node</th><th className="py-1 pr-2 font-medium">Step</th><th className="py-1 font-medium">What happened</th></tr></thead>
          <tbody>{data.events.map((e, i) => (
            <tr key={i} className="border-t align-top"><td className="py-1 pr-2 whitespace-nowrap">{formatDate(e.at)}</td><td className="py-1 pr-2">{e.node ?? ''}</td><td className="py-1 pr-2">{e.step ? STEP_WORDS[e.step] ?? e.step : ''}</td><td className="py-1">{e.kind.replace(/_/g, ' ')}: {e.detail}</td></tr>
          ))}</tbody>
        </table>
      </ScrollRegion>
    </div>
  );
}

function GuestTable({ guests, onOpen }: { guests: GuestRow[]; onOpen: (id: string) => void }) {
  if (!guests.length) return <p className="text-xs text-muted-foreground">The discovery lists no guest.</p>;
  return (
    <ScrollRegion label="Guests" className="relative overflow-x-auto max-h-96">
      <table className="w-full text-left text-xs" data-testid="proxmox-guests">
        <thead className="text-muted-foreground">
          <tr><th className="py-1 pr-2 font-medium">Guest</th><th className="py-1 pr-2 font-medium">Node</th><th className="py-1 pr-2 font-medium">State</th><th className="py-1 pr-2 font-medium">Patched by</th><th className="py-1 pr-2 font-medium">Updates</th><th className="py-1 font-medium"><span className="sr-only">Open</span></th></tr>
        </thead>
        <tbody>
          {guests.map((g) => (
            <tr key={g.id} className="border-t align-top" data-testid="proxmox-guest">
              <td className="py-1 pr-2"><span className="inline-flex items-center gap-1">{g.kind === 'lxc' ? <Boxes className="h-3 w-3" aria-hidden /> : null}{g.kind === 'lxc' ? 'Container' : 'VM'} {g.vmid}</span> {g.name}{g.generation > 1 ? <div className="text-muted-foreground">A new guest under a reused ID (generation {g.generation})</div> : null}</td>
              <td className="py-1 pr-2">{g.node}{g.movedFrom ? <div className="text-muted-foreground">Moved from {g.movedFrom}{g.movedAt ? ` ${formatDate(g.movedAt)}` : ''}</div> : null}</td>
              <td className="py-1 pr-2">{g.template ? 'Template' : g.status}{g.lock ? `, locked (${g.lock})` : ''}{g.missingSince ? ', no longer listed' : ''}</td>
              <td className="py-1 pr-2">{g.method ? METHOD_WORDS[g.method] : 'The worker inside the VM'}</td>
              <td className="py-1 pr-2">{g.kind !== 'lxc' ? '' : g.updates === null ? 'Not scanned yet' : `${g.updates}`}</td>
              <td className="py-1">{!g.template && <Button size="sm" variant="outline" onClick={() => onOpen(g.id)} aria-label={`Open ${g.kind === 'lxc' ? 'container' : 'VM'} ${g.vmid}`}>Open</Button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollRegion>
  );
}

function GuestPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const { data, isError } = useQuery<GuestView>({ queryKey: ['proxmox-guest', id], queryFn: () => proxmoxApi.guest(id).then((r) => r.data.data), retry: false, refetchInterval: 30_000 });
  const done = () => { qc.invalidateQueries({ queryKey: ['proxmox-guest', id] }); qc.invalidateQueries({ queryKey: ['proxmox-cluster'] }); };
  const act = useMutation({
    mutationFn: (b: { what: 'scan' | 'preview' | 'restart' | 'install'; reason: string; txnId?: string }) =>
      b.what === 'scan' ? proxmoxApi.ctScan(id, b.reason) : b.what === 'preview' ? proxmoxApi.ctPreview(id, b.reason) : b.what === 'restart' ? proxmoxApi.ctRestart(id, b.reason) : proxmoxApi.ctInstall(b.txnId!, b.reason),
    onSuccess: () => { done(); toast({ title: 'Requested', description: 'It waits for its approvers, then for the node.' }); },
    onError: (e) => { done(); toast({ title: 'Not requested', description: apiMessage(e, 'Refused.'), variant: 'destructive' }); },
  });
  if (isError) return <p className="text-xs text-muted-foreground">The guest could not be read.</p>;
  if (!data) return null;
  const ask = async (what: 'scan' | 'preview' | 'restart' | 'install', txnId?: string) => {
    const words = {
      scan: ['Scan this container from its node?', 'The node reads the container\'s packages through its package manager (no shell) and sends the signed scan. Nothing is changed.'],
      preview: ['Preview this container\'s updates?', 'The node simulates installing every update the latest scan lists (never a kernel, never a held package) inside the container. Nothing is installed.'],
      install: ['Install this previewed transaction in the container?', 'Exactly the previewed packages and versions; the node simulates again first and refuses if anything changed. Two approvers sign it.'],
      restart: ['Restart this container?', 'Everything in the container stops and starts again. Its node is not restarted. Two approvers sign it.'],
    }[what];
    const reason = await confirmAsk({ title: words[0], description: words[1], confirmLabel: 'Request', destructive: what === 'restart' || what === 'install', reason: { label: 'Reason', hint: 'Shown to the approvers and recorded.', ...REASON } });
    if (reason) act.mutate({ what, reason, txnId });
  };
  const preview = data.txns.find((t) => t.kind === 'preview' && t.status === 'succeeded');
  return (
    <div className="rounded-md border p-3 space-y-2 text-xs" data-testid="proxmox-guest-panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-sm">{data.kind === 'lxc' ? 'Container' : 'VM'} {data.vmid} {data.name}</span>
        <Button size="sm" variant="ghost" onClick={onClose}>Close</Button>
      </div>
      <p>On {data.node}; {data.unprivileged === null ? 'privilege not known' : data.unprivileged ? 'unprivileged' : 'privileged'}; {data.method ? METHOD_WORDS[data.method] : ''}. Identity: {data.fingerprint ? `fingerprint ${data.fingerprint}` : 'not known until it is first scanned from its node'}.</p>
      {data.scan ? <p>{data.scan.os ?? 'Operating system not known'}, {data.scan.pm ?? 'no package manager found'}; {data.scan.updates.length} update(s) listed; {data.scan.rebootRequired === null ? 'restart requirement not known' : data.scan.rebootRequired ? 'a restart is required' : 'no restart required'}.</p> : <p>Not scanned from its node yet.</p>}
      {!data.possible.ok && <p data-testid="proxmox-guest-why">Not possible now: {data.possible.reason}</p>}
      {data.possible.ok && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => ask('scan')} disabled={act.isPending}>Scan</Button>
          {data.scan && <Button size="sm" variant="outline" onClick={() => ask('preview')} disabled={act.isPending}>Preview updates</Button>}
          {preview && <Button size="sm" onClick={() => ask('install', preview.id)} disabled={act.isPending}>Install preview</Button>}
          {data.fingerprint && <Button size="sm" variant="outline" onClick={() => ask('restart')} disabled={act.isPending}>Restart container</Button>}
        </div>
      )}
      {data.kind === 'lxc' && (data.ctPolicyPossible || data.ctPolicy) && <CtPolicySection g={data} onDone={done} />}
      <SnapshotSection g={data} onDone={done} />
      {data.txns.length > 0 && (
        <ScrollRegion label={`Requests for container ${data.vmid}`} className="relative overflow-x-auto max-h-48">
          <table className="w-full text-left text-xs">
            <thead className="text-muted-foreground"><tr><th className="py-1 pr-2 font-medium">Asked</th><th className="py-1 pr-2 font-medium">What</th><th className="py-1 pr-2 font-medium">State</th><th className="py-1 font-medium">Result</th></tr></thead>
            <tbody>{data.txns.map((t) => (
              <tr key={t.id} className="border-t align-top"><td className="py-1 pr-2 whitespace-nowrap">{formatDate(t.createdAt)}</td><td className="py-1 pr-2">{t.kind}</td>
                <td className="py-1 pr-2"><StatusBadge tone={txnState(t.status).tone} label={txnState(t.status).label} /></td>
                <td className="py-1">{t.reasonCode ? `${t.reasonCode.replace(/_/g, ' ')}: ` : ''}{t.detail ?? ''}</td></tr>
            ))}</tbody>
          </table>
        </ScrollRegion>
      )}
    </div>
  );
}

/**
 * 0.276 (§281): the cluster's backup policy and each guest's evidence from the
 * latest signed discovery. A snapshot, a successful backup and a verified
 * backup are shown apart; none is a tested restore, and Rem0te never restores.
 */
function BackupPanel({ c }: { c: ClusterDetail }) {
  const b = c.backups;
  const bad = b.guests.filter((g) => g.state !== 'fresh');
  return (
    <div className="rounded-md border p-3 space-y-2 text-xs" data-testid="proxmox-backups">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-sm">Backups</span>
        {b.readAt === null ? <StatusBadge tone="unknown" label="No backup evidence" /> : b.complete === false ? <StatusBadge tone="warning" label="Evidence incomplete" /> : null}
        <span className="text-muted-foreground">Graded against {b.gradedAgainstHours} h{b.policySet ? ' (the cluster\'s policy)' : ' (no policy set: shown only)'}{b.readAt ? `; read ${formatDate(b.readAt)}` : ''}.</span>
      </div>
      <p className="text-muted-foreground">{b.words}</p>
      <p data-testid="proxmox-backup-counts">{b.counts.fresh} recent, {b.counts.stale} too old, {b.counts.missing} with none found, {b.counts.notVerified} not verified, {b.counts.unknown} not known.{b.notCovered === null ? ' Which guests no backup job covers is not known.' : b.notCovered.length ? ` No backup job covers: ${b.notCovered.join(', ')}.` : ' Every guest is in a backup job.'}</p>
      {b.storages.length > 0 && <p>Backup storages: {b.storages.map((s) => `${s.id} (${s.type || 'type not known'}${s.shared ? ', shared' : ''}${!s.read ? ', could not be read' : ''}; ${bytesWord(s.availBytes)} free of ${bytesWord(s.totalBytes)})`).join('; ')}.</p>}
      {bad.length > 0 && (
        <ScrollRegion label={`Backup evidence of ${c.name}`} className="relative overflow-x-auto max-h-64">
          <table className="w-full text-left text-xs" data-testid="proxmox-backup-guests">
            <thead className="text-muted-foreground"><tr><th className="py-1 pr-2 font-medium">Guest</th><th className="py-1 pr-2 font-medium">Backup</th><th className="py-1 pr-2 font-medium">Newest backup</th><th className="py-1 pr-2 font-medium">Verified</th><th className="py-1 pr-2 font-medium">Snapshots</th><th className="py-1 font-medium">Left out of backups</th></tr></thead>
            <tbody>{bad.map((g) => (
              <tr key={`${g.kind}-${g.vmid}`} className="border-t align-top">
                <td className="py-1 pr-2">{g.kind === 'lxc' ? 'Container' : 'VM'} {g.vmid}</td>
                <td className="py-1 pr-2"><StatusBadge tone={backupState(g.state).tone} label={backupState(g.state).label} /><div className="text-muted-foreground">{g.words}</div></td>
                <td className="py-1 pr-2">{g.lastBackupAt ? `${formatDate(g.lastBackupAt)}${g.lastBackupStorage ? ` on ${g.lastBackupStorage}` : ''}` : 'None found'}</td>
                <td className="py-1 pr-2">{g.lastVerifiedAt ? formatDate(g.lastVerifiedAt) : g.lastVerification === 'failed' ? 'Newest failed verification' : 'Not verified'}</td>
                <td className="py-1 pr-2">{g.snapshots === null ? 'Not read (on another node)' : `${g.snapshots}${g.lastSnapshotAt ? `, newest ${formatDate(g.lastSnapshotAt)}` : ''}`}</td>
                <td className="py-1">{g.excludedVolumes.length ? g.excludedVolumes.join(', ') : ''}</td>
              </tr>
            ))}</tbody>
          </table>
        </ScrollRegion>
      )}
      <BackupPolicyEditor c={c} />
    </div>
  );
}

function BackupPolicyEditor({ c }: { c: ClusterDetail }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const cur = c.backupPolicy.policy;
  const [hours, setHours] = useState(cur?.maxAgeHours ?? 24);
  const [verified, setVerified] = useState(cur?.requireVerified ?? false);
  const [rollouts, setRollouts] = useState(cur?.rollouts ?? true);
  const [guests, setGuests] = useState(cur?.guestInstalls ?? true);
  const [snap, setSnap] = useState<number | null>(cur?.snapshotHours ?? null);
  const save = useMutation({
    mutationFn: (b: { policy: BackupPolicy | null; reason: string }) => proxmoxApi.setBackupPolicy(c.id, b),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['proxmox-cluster', c.id] }); toast({ title: 'Backup policy saved' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const ask = async (clear: boolean) => {
    const reason = await confirmAsk({
      title: clear ? 'Remove the backup policy?' : 'Save the backup policy?',
      description: clear ? 'Nothing will require a backup before patching this cluster.' : 'Steps it covers are refused while a guest\'s backup is missing, too old, unverified (if required) or not known.',
      confirmLabel: clear ? 'Remove' : 'Save', destructive: clear, reason: { label: 'Reason', hint: 'Recorded in the audit log.', ...REASON },
    });
    if (!reason) return;
    save.mutate({ policy: clear ? null : { schema: 'rem0te-pve-backup-policy/1', maxAgeHours: hours, requireVerified: verified, rollouts, guestInstalls: guests, snapshotHours: snap }, reason });
  };
  const words = cur
    ? `Required: a backup at most ${cur.maxAgeHours} h old${cur.requireVerified ? ', verified by Proxmox Backup Server' : ''}, before ${[cur.rollouts ? 'each node\'s maintenance' : '', cur.guestInstalls ? 'a container install' : ''].filter(Boolean).join(' and ') || 'nothing'}${cur.snapshotHours ? `; and a Rem0te snapshot within ${cur.snapshotHours} h before a container install` : ''}.`
    : c.backupPolicy.unreadable ? 'The stored policy cannot be read: every step it would cover is refused until it is set again.' : 'No backup policy: nothing requires a backup before patching.';
  return (
    <div className="space-y-2 border-t pt-2" data-testid="proxmox-backup-policy">
      <p>{words}</p>
      {c.backupPolicy.mayEdit && (
        <>
          <div className="grid gap-2 sm:grid-cols-3">
            <div><Label htmlFor={`bk-age-${c.id}`} className="text-xs">Newest backup at most (hours)</Label>
              <select id={`bk-age-${c.id}`} className={selectClass} value={hours} onChange={(e) => setHours(Number(e.target.value))}>{[6, 12, 24, 48, 72, 168].map((h) => <option key={h} value={h}>{h}</option>)}</select></div>
            <div><Label htmlFor={`bk-snap-${c.id}`} className="text-xs">Snapshot before a container install</Label>
              <select id={`bk-snap-${c.id}`} className={selectClass} value={snap ?? ''} onChange={(e) => setSnap(e.target.value ? Number(e.target.value) : null)}><option value="">Not required</option>{[1, 4, 12, 24].map((h) => <option key={h} value={h}>Within {h} h</option>)}</select></div>
            <label className="flex items-center gap-2 min-h-6"><input type="checkbox" className="h-4 w-4" checked={verified} onChange={(e) => setVerified(e.target.checked)} />Verified by Proxmox Backup Server</label>
            <label className="flex items-center gap-2 min-h-6"><input type="checkbox" className="h-4 w-4" checked={rollouts} onChange={(e) => setRollouts(e.target.checked)} />Before each node&apos;s maintenance</label>
            <label className="flex items-center gap-2 min-h-6"><input type="checkbox" className="h-4 w-4" checked={guests} onChange={(e) => setGuests(e.target.checked)} />Before a container install</label>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={() => ask(false)} disabled={save.isPending}>Save backup policy</Button>
            {(cur || c.backupPolicy.unreadable) && <Button size="sm" variant="ghost" onClick={() => ask(true)} disabled={save.isPending}>Remove policy</Button>}
          </div>
        </>
      )}
    </div>
  );
}

/** 0.276 (§282): Rem0te's snapshots of this guest, and asking for one. Never a rollback, a deletion or a restore. */
function SnapshotSection({ g, onDone }: { g: GuestView; onDone: () => void }) {
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const take = useMutation({
    mutationFn: (reason: string) => proxmoxApi.snapshot(g.id, reason),
    onSuccess: () => { onDone(); toast({ title: 'Snapshot requested', description: 'It waits for two approvers, then for the node.' }); },
    onError: (e) => { onDone(); toast({ title: 'Not requested', description: apiMessage(e, 'Refused.'), variant: 'destructive' }); },
  });
  const ask = async () => {
    const reason = await confirmAsk({
      title: `Snapshot ${g.kind === 'lxc' ? 'container' : 'VM'} ${g.vmid}?`,
      description: 'Its node takes one named snapshot on the guest\'s own storage. It uses space there (a full thin pool stops every guest on it), it is not a backup, and Rem0te never rolls back to it or deletes it. Two approvers sign it.',
      confirmLabel: 'Request snapshot', destructive: true, reason: { label: 'Reason', hint: 'Shown to the approvers and recorded.', ...REASON },
    });
    if (reason) take.mutate(reason);
  };
  return (
    <div className="space-y-1" data-testid="proxmox-snapshots">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">Snapshots taken by Rem0te</span>
        {g.snapshotPossible.ok ? <Button size="sm" variant="outline" onClick={ask} disabled={take.isPending}>Snapshot</Button> : <span className="text-muted-foreground" data-testid="proxmox-snapshot-why">Snapshot not possible now: {g.snapshotPossible.reason}</span>}
      </div>
      {g.snapshots.length === 0 ? <p className="text-muted-foreground">None yet.</p> : (
        <ul className="space-y-1">{g.snapshots.map((x) => (
          <li key={x.id} className="flex flex-wrap items-center gap-2"><StatusBadge tone={txnState(x.status).tone} label={txnState(x.status).label} />
            <span>{x.name}{x.takenAt ? `, taken ${formatDate(x.takenAt)}` : ''}{x.status === 'succeeded' ? ' and listed on the node' : ''}{x.reasonCode ? `: ${x.reasonCode.replace(/_/g, ' ')}` : ''}{x.detail && x.status !== 'succeeded' ? ` (${x.detail})` : ''}</span></li>
        ))}</ul>
      )}
    </div>
  );
}

interface CtPolicyInput { packageRule: 'all' | 'only' | 'except'; packages: string[]; window: { days: string[]; start: string; end: string; timezone: string }; scan: boolean; preview: boolean }
const CT_DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'] as const;

/**
 * 0.311 (§317, pm.pve-ct-approval-rules): this container's own approval
 * rule (which updates a scheduled preview names) and weekly window. Inside
 * the window the server asks for a scan and then a preview, each waiting for
 * its approver; an install is never asked for. Bound to the container
 * identity (cluster, CTID, creation time).
 */
function CtPolicySection({ g, onDone }: { g: GuestView; onDone: () => void }) {
  const { toast } = useToast();
  const cur = g.ctPolicy?.policy ?? null;
  const [rule, setRule] = useState<CtPolicyInput['packageRule']>(cur?.packageRule ?? 'all');
  const [names, setNames] = useState((cur?.packages ?? []).join(' '));
  const [days, setDays] = useState<string[]>(cur?.window.days ?? ['sun']);
  const [start, setStart] = useState(cur?.window.start ?? '02:00');
  const [end, setEnd] = useState(cur?.window.end ?? '05:00');
  const [preview, setPreview] = useState(cur?.preview ?? true);
  const save = useMutation({
    mutationFn: (policy: CtPolicyInput | null) => proxmoxApi.setCtPolicy(g.id, { policy, reason: policy ? 'Container rule and window' : 'Container rule cleared' }),
    onSuccess: () => { onDone(); toast({ title: 'Saved', description: 'Scans and previews are asked for in the window; each waits for its approver. Installs are never asked for.' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const policy = (): CtPolicyInput => ({ packageRule: rule, packages: rule === 'all' ? [] : names.split(/[\s,]+/).filter(Boolean), window: { days, start, end, timezone: 'UTC' }, scan: true, preview });
  return (
    <div className="space-y-1 rounded border p-2" data-testid="proxmox-ct-policy">
      <div className="font-medium">Rule and window (scan and preview only)</div>
      {g.ctPolicy?.last && <p className="text-muted-foreground">Last: {g.ctPolicy.last.code.replace(/_/g, ' ')}{g.ctPolicy.last.message ? `: ${g.ctPolicy.last.message}` : ''}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-1">Updates to preview
          <select className={selectClass} value={rule} onChange={(e) => setRule(e.target.value as CtPolicyInput['packageRule'])}>
            <option value="all">All</option><option value="only">Only these</option><option value="except">All except these</option>
          </select>
        </label>
        {rule !== 'all' && <input className="h-9 rounded-md border border-input bg-background px-2 text-sm" aria-label="Package names, separated by spaces" value={names} onChange={(e) => setNames(e.target.value)} />}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {CT_DAYS.map((d) => <label key={d} className="flex items-center gap-1"><input type="checkbox" checked={days.includes(d)} onChange={(e) => setDays(e.target.checked ? [...days, d] : days.filter((x) => x !== d))} />{d}</label>)}
        <label className="flex items-center gap-1">From <input type="time" className="h-9 rounded-md border border-input bg-background px-2 text-sm" value={start} onChange={(e) => setStart(e.target.value)} /></label>
        <label className="flex items-center gap-1">to <input type="time" className="h-9 rounded-md border border-input bg-background px-2 text-sm" value={end} onChange={(e) => setEnd(e.target.value)} /> UTC</label>
        <label className="flex items-center gap-1"><input type="checkbox" checked={preview} onChange={(e) => setPreview(e.target.checked)} />Preview after the scan</label>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" onClick={() => save.mutate(policy())} disabled={save.isPending || !days.length}>Save rule</Button>
        {cur && <Button size="sm" variant="ghost" onClick={() => save.mutate(null)} disabled={save.isPending}>Clear</Button>}
      </div>
      <p className="text-muted-foreground">A new container under the same CTID does not inherit this rule. Installing still needs two approvers on the exact previewed transaction.</p>
    </div>
  );
}

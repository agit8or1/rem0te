'use client';

import { FormTemplatePicker } from '@/components/common/form-template-picker';
import { MAINTENANCE_TEMPLATES, NOTIFY_TEMPLATES, maintenancePreview, notifyPreview } from '@/lib/form-templates';
import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, BellOff, Plus, Sparkles, Trash2 } from 'lucide-react';
import { businessesApi, emailApi, integrationsApi, monitoringApi, type EmailRecipientView, type MonitorKindId, type Severity } from '@/lib/api-client';
import { EmailOffNotice, RecipientsCard } from '@/components/email/recipients-card';
import { usePermissions } from '@/lib/auth';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import { PageHeader } from '@/components/common/page-header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { apiError } from '@/components/security-controls/shared';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';
import { deviceGroupsApi } from '@/components/endpoints/list/api';
import { useConfirm } from '@/components/providers/confirm-provider';
import { ProfilesCard } from '@/components/monitoring/profiles-card';
import type { MonitorProfileView } from '@/lib/api-client';

/**
 * Monitoring → Monitoring policies (0.29).
 *
 * Monitors are inherited global → business → site → device group → computer;
 * the most specific monitor with a given key wins, and a disabled one
 * switches the inherited monitor off there. Between two device groups a
 * computer is in (0.35), the lower priority number wins. Maintenance windows hold notifications (the
 * alert is still recorded) and are unrelated to containment, which stops
 * writes. Who is notified needs fresh authentication to change.
 */

type Rule = {
  id: string; scopeKey: string; scope: 'global' | 'business' | 'site' | 'group' | 'endpoint'; businessId: string | null; siteId: string | null; endpointId: string | null;
  groupId?: string | null; priority?: number | null; group?: { id: string; name: string | null } | null;
  key: string; kind: MonitorKindId; name: string; enabled: boolean; severity: Severity; params: Record<string, unknown>; updatedAt: string;
};
type Starter = { key: string; kind: MonitorKindId; name: string; severity: Severity; params: Record<string, unknown> };
/** 0.81: a backup agent's monitor template, offered here and never added by itself. */
type Template = { id: string; vendor: string; label: string; description: string; source: string; rules: Starter[] };
type Rules = { rules: Rule[]; recommended: Starter[]; templates?: Template[]; profiles?: MonitorProfileView[]; may: { global: boolean; business: boolean } };
/** Kinds whose recommended starter fills in New monitor's key, name, severity and params when picked (0.36; from the recommended set since 0.36.1). */
const PREFILL: readonly MonitorKindId[] = ['AGENT_SILENT'];
type Window = { id: string; scopeKey: string; ruleKeys: string[]; reason: string; startsAt: string; endsAt: string; revokedAt: string | null; active: boolean };
/** A webhook, or (0.34) a confirmed email recipient. `email`/`confirmed` come back from the server for display only. */
type Dest = { label: string; url: string } | { label: string; recipientId: string; email?: string | null; confirmed?: boolean };
type Level = { afterMinutes: number; minSeverity: Severity; destinations: Dest[] };
const isEmailHint = (l: Level) => l.destinations.some((d) => 'recipientId' in d);
const isEmail = (d: Dest): d is { label: string; recipientId: string; email?: string | null; confirmed?: boolean } => 'recipientId' in d;
/** What the API accepts: the display-only fields are dropped. */
const wire = (d: Dest) => (isEmail(d) ? { label: d.label, recipientId: d.recipientId } : { label: d.label, url: d.url });
type PolicyView = { scopeKey: string; levels: Level[]; ticketing: { enabled: boolean; minSeverity: Severity }; updatedAt: string };
type Policy = { global: PolicyView | null; business: PolicyView | null; effective: 'business' | 'global' | 'none'; may: { global: boolean; business: boolean } };

const SEVERITIES: Severity[] = ['INFO', 'WARNING', 'CRITICAL'];
const EVENT_LOGS = ['System', 'Application', 'Security', 'Setup'];

/** Form fields per monitor kind. Validation is the server's; this only shapes the input. */
const KIND: Record<MonitorKindId, { label: string; hint: string; fields: { k: string; label: string; type: 'int' | 'text' | 'bool' | 'list' | 'log' | 'drives' | 'mounts' | 'classes'; def: unknown }[] }> = {
  OFFLINE: { label: 'Device offline', hint: 'No heartbeat for this long.', fields: [{ k: 'minutes', label: 'Minutes without a heartbeat', type: 'int', def: 15 }] },
  DISK_FREE: { label: 'Disk space', hint: 'The system disk below this much free.', fields: [{ k: 'minFreePercent', label: 'Minimum free %', type: 'int', def: 10 }] },
  CPU_HIGH: { label: 'Processor busy', hint: 'Above this for several heartbeats in a row.', fields: [{ k: 'percent', label: 'Percent', type: 'int', def: 95 }, { k: 'samples', label: 'Heartbeats in a row', type: 'int', def: 5 }] },
  MEMORY_HIGH: { label: 'Memory used', hint: 'Above this for several heartbeats in a row.', fields: [{ k: 'percent', label: 'Percent', type: 'int', def: 95 }, { k: 'samples', label: 'Heartbeats in a row', type: 'int', def: 5 }] },
  SERVICE_STOPPED: {
    label: 'Windows service stopped', hint: 'The agent reports this service each heartbeat.',
    fields: [{ k: 'service', label: 'Service name (e.g. Spooler)', type: 'text', def: '' }, { k: 'alertIfMissing', label: 'Alert if it is not installed', type: 'bool', def: false }, { k: 'ignoreDisabled', label: 'Ignore it when disabled', type: 'bool', def: true }],
  },
  EVENT_MATCH: {
    label: 'Event log match', hint: 'Matching events since the last report. Name at least one of IDs, levels or provider.',
    fields: [
      { k: 'log', label: 'Log', type: 'log', def: 'System' }, { k: 'ids', label: 'Event IDs (comma-separated)', type: 'list', def: [] },
      { k: 'levels', label: 'Levels (1 critical, 2 error, 3 warning)', type: 'list', def: [] }, { k: 'provider', label: 'Provider (optional)', type: 'text', def: '' },
      { k: 'threshold', label: 'Events before alerting', type: 'int', def: 1 }, { k: 'clearAfterMinutes', label: 'Clear after minutes quiet', type: 'int', def: 60 },
    ],
  },
  REBOOT_PENDING: { label: 'Restart pending', hint: 'The device has reported a pending restart (Windows, or a Linux package manager) for this long.', fields: [{ k: 'hours', label: 'Hours', type: 'int', def: 72 }] },
  // 0.36. Never on by default; one of the monitors “Add recommended” offers since 0.36.1.
  AGENT_SILENT: {
    label: 'Agent silent (RustDesk still reachable)',
    hint: 'RustDesk still reaches the device but its agent has not checked in for this long (30 minutes to 7 days), so its monitoring, patching and inventory values are going stale. It clears when the agent checks in again. Off until someone adds it — here or with “Add recommended”.',
    fields: [{ k: 'minutes', label: 'Minutes without an agent check-in', type: 'int', def: 60 }],
  },
  // 0.55: read from what the server already stores; no agent change.
  DRIVE_FREE: {
    label: 'Drive space (every fixed drive and mount point)',
    hint: 'Each fixed drive the inventory reports (C:, D:, …) and each Linux or macOS mount point (/home, /Volumes/Backup, …), one alert per volume. Memory-backed and system filesystems (tmpfs, squashfs, overlay, devfs, /System/Volumes, …) are never included. The inventory runs about every six hours, so this is slower than the system-disk monitor, which reads C: or / on every heartbeat — leave C: and / out here if you use both. Leave both “only these” lists blank to cover every volume; name any drive or mount point and only the named ones are covered. It clears 2 points above the line.',
    fields: [
      { k: 'minFreePercent', label: 'Minimum free %', type: 'int', def: 10 }, { k: 'minFreeMb', label: 'Or minimum free MB (optional)', type: 'int', def: '' },
      { k: 'drives', label: 'Only these drives (Windows)', type: 'drives', def: [] }, { k: 'exceptDrives', label: 'Except these drives', type: 'drives', def: ['C:'] },
      { k: 'mounts', label: 'Only these mount points (Linux, macOS)', type: 'mounts', def: [] }, { k: 'exceptMounts', label: 'Except these mount points', type: 'mounts', def: ['/'] },
    ],
  },
  UPTIME_LONG: {
    label: 'Not restarted for a long time',
    hint: 'The device has been up this many days, from the boot time its heartbeat reports. An offline device is not judged: it may have restarted since.',
    fields: [{ k: 'days', label: 'Days without a restart', type: 'int', def: 30 }],
  },
  UPDATES_MISSING: {
    label: 'Security updates outstanding',
    hint: 'Security or critical updates the signed agent’s patch scan has offered for this many days, counted from when Rem0te first saw each one. Needs the signed agent; a scan over 36 hours old is not judged.',
    fields: [{ k: 'days', label: 'Days outstanding', type: 'int', def: 30 }, { k: 'classes', label: 'Classes', type: 'classes', def: ['security', 'critical'] }],
  },
  UPDATE_FAILED: {
    label: 'Update install failed',
    hint: 'An update failed to install in this many days — in Windows Update’s own history or in a Rem0te patch deployment. It clears once the update installs, or when the failure is older than the window.',
    fields: [{ k: 'days', label: 'Look back (days)', type: 'int', def: 7 }],
  },
  // 0.56. Never on by default and not in “Add recommended”: add it here.
  WARRANTY_EXPIRING: {
    label: 'Hardware warranty ending',
    hint: 'The device’s stored warranty end date (entered on its device page, or read from Dell, Lenovo, HP or Apple when that lookup is on) is within this many days, or has passed. One alert per device; it clears when the date moves out of the window and is raised again, naming the new date, when the date changes. A device with no date stored never alerts.',
    fields: [{ k: 'daysBefore', label: 'Days before the end date', type: 'int', def: 30 }],
  },
  // 0.81. Backup provider facts (Backups page), never in “Add recommended”. One alert per backup asset linked to a computer; an unlinked asset never alerts.
  BACKUP_STALE: {
    label: 'Backup stale',
    hint: 'No successful backup job for this long — or, when the asset or customer has an RPO target, for that target. A successful job is not a verified restore. A new asset is given the window before it alerts. Needs a connected backup provider (Backups page).',
    fields: [{ k: 'hours', label: 'Hours without a successful backup', type: 'int', def: 26 }],
  },
  BACKUP_FAILED: {
    label: 'Backup failed',
    hint: 'The newest finished backup jobs failed this many times in a row. It clears when a job succeeds. Needs a connected backup provider.',
    fields: [{ k: 'consecutive', label: 'Failed jobs in a row', type: 'int', def: 1 }],
  },
  DRILL_FAILED: {
    label: 'Restore drill failed',
    hint: 'A real (not simulated) restore drill failed within this many days, and none has passed since. Simulated drills never count. Needs a provider that reports drills.',
    fields: [{ k: 'days', label: 'Look back (days)', type: 'int', def: 30 }],
  },
  RPO_EXCEEDED: {
    label: 'RPO exceeded',
    hint: 'The newest recovery point is older than the asset’s RPO target, else the customer’s (set on the Backups page). Assets with no target are skipped unless you give a fallback here.',
    fields: [{ k: 'fallbackHours', label: 'Fallback hours where no target is set (optional)', type: 'int', def: '' }],
  },
  // 0.133. Security policy drift (Security & Compliance → Policies), never in “Add recommended”. One alert per device and policy.
  SECURITY_POLICY_DRIFT: {
    label: 'Security policy drift',
    hint: 'A device has been out of a security policy’s compliance for this many hours: a setting the policy requires fails, from current evidence, with no exception. It clears when the device is compliant again (or an exception covers it, or the policy stops applying). Unknown or not recently checked compliance never raises it and never clears it. The alert names the policy by id only. Off until someone adds it; a policy change can put many devices out of compliance at once, so set the hours and a notification policy with that in mind. To be told once when many devices drift from one policy together, set a group size: the devices are then listed under one grouped alert, each still with its own.',
    fields: [
      { k: 'hours', label: 'Hours out of compliance before alerting', type: 'int', def: 24 }, { k: 'conflicts', label: 'Also alert when assignments are in conflict', type: 'bool', def: true },
      // 0.142: grouping is off unless a number is given here (blank or 0). Each device keeps its own alert; only the notification is shared.
      { k: 'group', label: 'Group into one alert from this many devices on one policy (optional, 2–1000)', type: 'int', def: '' },
      { k: 'groupMinutes', label: 'While grouping, wait this many minutes before notifying for one device (optional, default 60)', type: 'int', def: '' },
    ],
  },
  // 0.211 (§206). Credential rotation (Settings → Remote access, Rotate after use), never in “Add recommended”. One alert per device.
  CREDENTIAL_ROTATION: {
    label: 'Credential rotation',
    hint: 'A new RustDesk password was staged for a device (by Rotate after use, by someone losing access, or by hand) and the device has not acknowledged it for this many hours (24 at least, the console’s own overdue window), or Rotate after use gave up after its retries. It can also alert, on the next monitoring pass rather than after the hours, when the server refuses the device’s confirmation of a rotation, and when access was revoked from someone the password had been shown to and the rotation that had to follow could not be staged (a failed staging, a containment pause, no device secret, or the read-only standard agent). On a Linux, macOS or Managed Secure Access device, which the server can never rotate, the alert says the password must be changed on the device, and clears when someone with permission attests that it was (Attest password changed on the offboarding case; the attestation is recorded and audited under their name, not checked by the server). Until the device acknowledges, the password that was handed out keeps working. It clears only when the device acknowledges a new password, a person attests the change where the server cannot rotate it, or nothing is pending, refused, given up or left unstaged any more; staging it again keeps the alert open. The alert carries no password, only the device, the cause and the times. Off until someone adds it.',
    fields: [
      { k: 'hours', label: 'Hours a staged rotation may wait for the device (24–720)', type: 'int', def: 24 },
      { k: 'failed', label: 'Also alert when Rotate after use gives up', type: 'bool', def: true },
      // 0.218 (§213).
      { k: 'refused', label: 'Also alert when the server refuses the device’s confirmation (without waiting the hours)', type: 'bool', def: true },
      { k: 'notStaged', label: 'Also alert when a rotation after access was revoked could not be staged', type: 'bool', def: true },
    ],
  },  // 0.239 (§235). A forecast from each drive's stored history, never in “Add recommended”. One alert per drive.
  DISK_FORECAST: {
    label: 'Disk forecast to fill',
    hint: 'Each fixed drive (C:, D:, …) and each Linux or macOS mount point (/, /home, …; never tmpfs, squashfs, overlay or the macOS system volumes) whose stored history says it will be full within this many days at the rate it has been filling: a robust trend (Theil–Sen) through the inventory pass’s readings, about every six hours, over the last 7, 14 or 30 days. It never forecasts from too little: fewer than 8 readings, under 3 days of them, a device that stopped reporting, or growth too small to tell from noise give no forecast, and no forecast neither raises nor clears an alert. Space freed (a drop of 5 points or more) restarts the trend from there and clears the alert. A low-confidence forecast does not alert. It clears once the forecast is a quarter beyond the line (at least two days). Leave both “only these” lists blank to cover every volume; name any drive or mount point and only the named ones are covered. Off until someone adds it.',
    fields: [
      { k: 'days', label: 'Alert when full within this many days (1–180)', type: 'int', def: 14 },
      { k: 'windowDays', label: 'Days of history the trend is drawn from (7, 14 or 30)', type: 'int', def: 14 },
      { k: 'drives', label: 'Only these drives (Windows)', type: 'drives', def: [] }, { k: 'exceptDrives', label: 'Except these drives', type: 'drives', def: [] },
      { k: 'mounts', label: 'Only these mount points (Linux, macOS)', type: 'mounts', def: [] }, { k: 'exceptMounts', label: 'Except these mount points', type: 'mounts', def: [] },
    ],
  },
  // 0.326 (§352). Never in “Add recommended”: add it here. One alert per Windows device; reads only what is stored.
  WINDOWS_SUPPORT: {
    label: 'Windows support',
    hint: 'A Windows device whose build no longer receives security updates (Rem0te’s end-of-servicing table, from the caption and build its inventory reports), whose support ends within the days given, or, when the Security Update Guide feed is on and current (Security → Vulnerabilities), whose Windows revision lacks a monthly update Microsoft released more than the days given ago. Extended Security Updates cannot be seen from here. A build the table does not know, a device that is not Windows, or a feed that is off never raises it. One alert per device, notified once; it is raised again only when the cause changes (ending soon to out of support), and clears when the inventory reports a supported build or a revision with the update. Off until someone adds it.',
    fields: [
      { k: 'daysBefore', label: 'Also alert this many days before support ends (0 = only once ended)', type: 'int', def: 90 },
      { k: 'behindDays', label: 'Alert on a monthly update missing for this many days (30–180; 0 = off)', type: 'int', def: 45 },
    ],
  },

};

const fmt = (d: string | null | undefined) => (d ? new Date(d).toLocaleString() : '—');
const scopeLabel = (r: { scope: string; group?: { name: string | null } | null; priority?: number | null }) =>
  r.scope === 'group' ? `Group ${r.group?.name ?? ''} · priority ${r.priority ?? '—'}` : ({ global: 'Global', business: 'Customer', site: 'Site', endpoint: 'Device' } as Record<string, string>)[r.scope] ?? r.scope;
const paramsText = (p: Record<string, unknown>) => Object.entries(p).filter(([, v]) => v !== '' && !(Array.isArray(v) && v.length === 0)).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : String(v)}`).join(' · ');

function Notice({ n }: { n: { ok: boolean; text: string } | null }) {
  if (!n) return null;
  return <div className={`rounded-md border p-3 text-sm ${n.ok ? 'border-status-success-base/40 bg-status-success-soft text-status-success' : 'border-destructive/40 bg-destructive/10 text-status-critical'}`}>{n.text}</div>;
}

export default function MonitoringSettingsPage() {
  const { user, isPlatformAdmin, canManageTechnicians, technician, businessId: ownBusiness } = usePermissions();
  const msp = (isPlatformAdmin || canManageTechnicians) && !technician;
  // ?businessId= opens one business's policies (Add device links here). Read
  // after mount so the page still prerenders; only meaningful to someone who
  // may pick a business at all, and the server re-checks the choice.
  // 0.198.2: read without an effect; the address's until one is picked here.
  const search = useLocationSearch();
  const urlBusiness = useBrowserValue(() => {
    const b = new URLSearchParams(search).get('businessId');
    return b && /^[a-z0-9]{10,40}$/.test(b) ? b : '';
  }, '');
  const [pickedSet, setPicked] = useState<string | null>(null);
  const picked = pickedSet ?? urlBusiness;
  const businessId = ownBusiness ?? (picked || null);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const fail = (e: unknown) => setNotice({ ok: false, text: apiError(e).message });
  const ok = (text: string) => setNotice({ ok: true, text });

  const { data: businesses } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['businesses-for-monitoring'],
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
    enabled: msp && !ownBusiness,
  });

  if (!user) return null;
  return (
    <div className="space-y-4 p-4 md:p-6">
      <Link href="/settings" className="inline-flex items-center text-sm text-muted-foreground hover:underline">
        <ArrowLeft className="mr-1 h-4 w-4" />Settings
      </Link>
      <PageHeader
        title="Monitoring"
        description="What is watched, when alerts stay quiet, and who is told. Nothing here changes a device — monitors only read what the agent already reports."
        actions={<div className="flex flex-wrap gap-2"><Button variant="outline" asChild><Link href="/settings/templates">Templates and presets</Link></Button><Button variant="outline" asChild><Link href={businessId ? `/settings/monitoring/network?businessId=${encodeURIComponent(businessId)}` : '/settings/monitoring/network'}>Network monitors</Link></Button><Button variant="outline" asChild><Link href="/alerts">Open alerts</Link></Button></div>}
      />
      {msp && !ownBusiness && (
        <div className="space-y-1">
          <Label htmlFor="mon-business">Customer</Label>
          <select id="mon-business" className="w-full rounded-md border bg-background p-2 text-sm md:w-96" value={picked} onChange={(e) => { setPicked(e.target.value); setNotice(null); }}>
            <option value="">Global (every customer)</option>
            {(businesses ?? []).map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}
      <Notice n={notice} />
      <Tabs defaultValue="monitors">
        <TabsList className="h-auto flex-wrap">
          <TabsTrigger value="monitors">Monitors</TabsTrigger>
          <TabsTrigger value="windows">Maintenance windows</TabsTrigger>
          <TabsTrigger value="notify">Notifications</TabsTrigger>
        </TabsList>
        <TabsContent value="monitors"><Monitors businessId={businessId} ok={ok} fail={fail} /></TabsContent>
        <TabsContent value="windows"><Windows businessId={businessId} ok={ok} fail={fail} /></TabsContent>
        <TabsContent value="notify" className="space-y-4">
          <Notify businessId={businessId} ok={ok} fail={fail} />
          <AutoTickets businessId={businessId} ok={ok} fail={fail} />
          <RecipientsCard scope={businessId ? 'business' : 'global'} businessId={businessId} ok={ok} fail={fail} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

type Props = { businessId: string | null; ok: (t: string) => void; fail: (e: unknown) => void };

function ParamFields({ kind, value, onChange }: { kind: MonitorKindId; value: Record<string, unknown>; onChange: (v: Record<string, unknown>) => void }) {
  return (
    <div className="grid gap-2 md:grid-cols-3">
      {KIND[kind].fields.map((f) => {
        const v = value[f.k] ?? f.def;
        const set = (x: unknown) => onChange({ ...value, [f.k]: x });
        if (f.type === 'bool') return <label key={f.k} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!!v} onChange={(e) => set(e.target.checked)} />{f.label}</label>;
        if (f.type === 'classes') return (
          <div key={f.k} className="space-y-1"><Label>{f.label}</Label>
            <div className="flex gap-3 text-sm">
              {(['security', 'critical'] as const).map((c) => {
                const list = Array.isArray(v) ? (v as string[]) : [];
                return <label key={c} className="flex items-center gap-1"><input type="checkbox" checked={list.includes(c)} onChange={(e) => set(e.target.checked ? [...list, c] : list.filter((x) => x !== c))} />{c}</label>;
              })}
            </div>
          </div>
        );
        if (f.type === 'drives') return (
          <div key={f.k} className="space-y-1"><Label>{f.label}</Label>
            <Input aria-label={f.label} value={Array.isArray(v) ? v.join(', ') : ''} placeholder="e.g. D, E" onChange={(e) => set(e.target.value.split(/[,\s]+/).filter(Boolean).map((x) => x.toUpperCase()))} />
          </div>
        );
        // 0.246 (§243): mount points are case-sensitive and may hold spaces: one per line or comma.
        if (f.type === 'mounts') return (
          <div key={f.k} className="space-y-1"><Label>{f.label}</Label>
            <Input aria-label={f.label} value={Array.isArray(v) ? v.join(', ') : ''} placeholder="e.g. /, /home" onChange={(e) => set(e.target.value.split(',').map((x) => x.trim()).filter(Boolean))} />
          </div>
        );
        if (f.type === 'log') return (
          <div key={f.k} className="space-y-1"><Label>{f.label}</Label>
            <select aria-label={f.label} className="w-full rounded-md border bg-background p-2 text-sm" value={String(v)} onChange={(e) => set(e.target.value)}>{EVENT_LOGS.map((l) => <option key={l}>{l}</option>)}</select>
          </div>
        );
        return (
          <div key={f.k} className="space-y-1"><Label>{f.label}</Label>
            <Input aria-label={f.label} value={Array.isArray(v) ? v.join(',') : String(v ?? '')} inputMode={f.type === 'int' || f.type === 'list' ? 'numeric' : undefined}
              onChange={(e) => set(f.type === 'int' ? (e.target.value === '' ? '' : Number(e.target.value)) : f.type === 'list' ? e.target.value.split(/[,\s]+/).filter(Boolean).map(Number) : e.target.value)} />
          </div>
        );
      })}
    </div>
  );
}
const clean = (p: Record<string, unknown>) => Object.fromEntries(Object.entries(p).filter(([, v]) => v !== ''));
const defaults = (k: MonitorKindId) => Object.fromEntries(KIND[k].fields.map((f) => [f.k, f.def]));

function Monitors({ businessId, ok, fail }: Props) {
  const confirmAsk = useConfirm();
  const qc = useQueryClient();
  const { data, error } = useQuery<Rules>({ queryKey: ['mon-rules', businessId], queryFn: () => monitoringApi.rules(businessId).then((r) => r.data.data), retry: false });
  const refresh = () => qc.invalidateQueries({ queryKey: ['mon-rules'] });
  const atScope: 'global' | 'business' = businessId ? 'business' : 'global';
  const mayHere = !!data && (atScope === 'global' ? data.may.global : data.may.business);

  const [adding, setAdding] = useState(false);
  const [kind, setKind] = useState<MonitorKindId>('SERVICE_STOPPED');
  const [key, setKey] = useState(''); const [name, setName] = useState('');
  const [severity, setSeverity] = useState<Severity>('WARNING');
  const [params, setParams] = useState<Record<string, unknown>>(defaults('SERVICE_STOPPED'));
  const [editing, setEditing] = useState<string | null>(null);
  const [editParams, setEditParams] = useState<Record<string, unknown>>({});
  // 0.35: a monitor for one of this business's device groups, with a priority.
  const [groupId, setGroupId] = useState('');
  const [priority, setPriority] = useState('');
  const [editPriority, setEditPriority] = useState('');
  const groups = useQuery({ queryKey: ['mon-groups', businessId], queryFn: () => deviceGroupsApi.list(businessId!), enabled: !!businessId, retry: false });

  const create = useMutation({
    mutationFn: () => monitoringApi.createRule(groupId && businessId
      ? { scope: 'group', businessId, groupId, priority: priority === '' ? undefined : Number(priority), key, kind, name, severity, params: clean(params) }
      : { scope: atScope, ...(businessId ? { businessId } : {}), key, kind, name, severity, params: clean(params) }),
    onSuccess: () => { ok(`Monitor “${name}” added.`); setAdding(false); setKey(''); setName(''); refresh(); }, onError: fail,
  });
  const recommended = useMutation({
    mutationFn: () => monitoringApi.addRecommended(atScope, businessId ?? undefined).then((r) => r.data.data as { added: unknown[] }),
    onSuccess: (r) => { ok(r.added.length ? `Added ${r.added.length} recommended monitors.` : 'The recommended monitors are all here already.'); refresh(); }, onError: fail,
  });
  const template = useMutation({
    mutationFn: (id: string) => monitoringApi.addTemplate(id, atScope, businessId ?? undefined).then((r) => r.data.data as { added: unknown[] }),
    onSuccess: (r) => { ok(r.added.length ? `Added ${r.added.length} monitor${r.added.length === 1 ? '' : 's'}.` : 'That template’s monitors are here already.'); refresh(); }, onError: fail,
  });
  const update = useMutation({
    mutationFn: (v: { id: string; data: Parameters<typeof monitoringApi.updateRule>[1] }) => monitoringApi.updateRule(v.id, v.data),
    onSuccess: () => { ok('Saved.'); setEditing(null); refresh(); }, onError: fail,
  });
  const remove = useMutation({ mutationFn: (id: string) => monitoringApi.deleteRule(id), onSuccess: () => { ok('Removed.'); refresh(); }, onError: fail });
  const override = useMutation({
    mutationFn: (r: Rule) => monitoringApi.createRule({ scope: 'business', businessId: businessId!, key: r.key, kind: r.kind, name: r.name, severity: r.severity, enabled: false, params: r.params }),
    onSuccess: () => { ok('Switched off for this customer (an override with the same key).'); refresh(); }, onError: fail,
  });

  if (error) return <p className="p-4 text-sm text-muted-foreground">{apiError(error).message}</p>;
  if (!data) return <p className="p-4 text-sm text-muted-foreground">Loading…</p>;
  const shown = data.rules.filter((r) => (businessId ? true : r.scope === 'global'));
  const overridden = new Set(data.rules.filter((r) => r.scope === 'business').map((r) => r.key));

  return (
    <Card data-testid="mon-rules">
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <CardTitle className="text-sm">Monitors {businessId ? 'for this customer (and inherited)' : '— global, inherited by every customer'}</CardTitle>
        {mayHere && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" disabled={recommended.isPending} onClick={() => recommended.mutate()}><Sparkles className="mr-1 h-4 w-4" />Add recommended</Button>
            <Button size="sm" onClick={() => setAdding((x) => !x)}><Plus className="mr-1 h-4 w-4" />New monitor</Button>
          </div>
        )}
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {!mayHere && <p className="text-muted-foreground">You can see these but not change them{atScope === 'global' ? ' — global monitors are set by the MSP' : ' — that needs monitoring:configure for the whole customer'}.</p>}
        {adding && (
          <div className="space-y-3 rounded-md border p-3" data-testid="mon-new">
            <div className="grid gap-2 md:grid-cols-4">
              <div className="space-y-1"><Label>Kind</Label>
                <select className="w-full rounded-md border bg-background p-2" value={kind} aria-label="Kind" data-testid="mon-new-kind" onChange={(e) => {
                  const k = e.target.value as MonitorKindId; setKind(k); setParams(defaults(k));
                  // The agent-silent starter fills in its key, name and severity when they are still empty.
                  const st = PREFILL.includes(k) ? data.recommended.find((o) => o.kind === k) : undefined;
                  if (st) { if (!key) setKey(st.key); if (!name) setName(st.name); setSeverity(st.severity); setParams({ ...defaults(k), ...st.params }); }
                }}>
                  {(Object.keys(KIND) as MonitorKindId[]).map((k) => <option key={k} value={k}>{KIND[k].label}</option>)}
                </select>
              </div>
              <div className="space-y-1"><Label>Key</Label><Input aria-label="Key" value={key} placeholder="e.g. spooler" onChange={(e) => setKey(e.target.value.toLowerCase())} /></div>
              <div className="space-y-1"><Label>Name</Label><Input aria-label="Name" value={name} placeholder="Print Spooler stopped" onChange={(e) => setName(e.target.value)} /></div>
              <div className="space-y-1"><Label>Severity</Label>
                <select className="w-full rounded-md border bg-background p-2" value={severity} aria-label="Severity" onChange={(e) => setSeverity(e.target.value as Severity)}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
              </div>
            </div>
            {businessId && (
              <div className="grid gap-2 md:grid-cols-4">
                <div className="space-y-1"><Label>For</Label>
                  <select className="w-full rounded-md border bg-background p-2" value={groupId} aria-label="For" onChange={(e) => setGroupId(e.target.value)} data-testid="mon-new-group">
                    <option value="">The whole customer</option>
                    {(groups.data?.groups ?? []).filter((g) => !g.legacy).map((g) => <option key={g.id} value={g.id}>Group: {g.name}</option>)}
                  </select>
                </div>
                {groupId && <div className="space-y-1"><Label>Priority (1 first)</Label><Input aria-label="Priority" type="number" min={1} max={999} value={priority} placeholder="e.g. 10" onChange={(e) => setPriority(e.target.value)} /></div>}
              </div>
            )}
            <p className="text-xs text-muted-foreground">{KIND[kind].hint} The key is how inheritance works: a monitor here with the key of an inherited one replaces it.{groupId ? ' A group monitor beats the customer and site ones for the group’s devices; a device in two groups with this key follows the lower priority number.' : ''}</p>
            <ParamFields kind={kind} value={params} onChange={setParams} />
            <Button size="sm" disabled={!key || !name || create.isPending} onClick={() => create.mutate()}>Add monitor</Button>
          </div>
        )}
        {mayHere && (data.profiles?.length ?? 0) > 0 && (
          <ProfilesCard
            businessId={businessId} profiles={data.profiles!} groups={businessId ? (groups.data?.groups ?? []) : []} mayGlobal={data.may.global}
            paramsText={paramsText} ok={ok} fail={fail} onChanged={refresh}
          />
        )}
        {mayHere && (data.templates?.length ?? 0) > 0 && (
          <details className="rounded-md border p-3" data-testid="mon-templates">
            <summary className="cursor-pointer font-medium">Backup agent templates</summary>
            <p className="mt-2 text-xs text-muted-foreground">Service monitors for backup agents on Windows, added only when you press one. A device without that agent raises nothing. Each service name is taken from the vendor’s own material (linked); event-log templates are not offered because neither vendor documents a Windows event for a failed backup.</p>
            <div className="mt-2 space-y-2">
              {data.templates!.map((t) => (
                <div key={t.id} className="flex flex-wrap items-center gap-2" data-template={t.id}>
                  <span className="font-medium">{t.label}</span>
                  <span className="text-xs text-muted-foreground">{t.rules.map((r) => String(r.params.service ?? r.key)).join(', ')}</span>
                  <a className="text-xs underline" href={t.source} target="_blank" rel="noopener noreferrer">source</a>
                  <Button size="sm" variant="outline" className="ml-auto" disabled={template.isPending} onClick={() => template.mutate(t.id)}>Add</Button>
                  <p className="basis-full text-xs text-muted-foreground">{t.description}</p>
                </div>
              ))}
            </div>
          </details>
        )}
        {shown.length === 0 && <p className="text-muted-foreground">No monitors yet. {mayHere ? '“Add recommended” sets up offline, disk, other-drive, CPU, memory, restart-pending, disk-error, agent-silent, outstanding-update and failed-update monitors you can then adjust.' : ''}</p>}
        <div className="divide-y rounded-md border">
          {shown.map((r) => (
            <div key={r.id} className="p-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline">{scopeLabel(r)}</Badge>
                <span className={`font-medium ${r.enabled ? '' : 'text-muted-foreground line-through'}`}>{r.name}</span>
                <code className="text-xs text-muted-foreground">{r.key}</code>
                <Badge variant="secondary">{r.severity.toLowerCase()}</Badge>
                {!r.enabled && <Badge variant="outline">off here</Badge>}
                {businessId && r.scope === 'global' && overridden.has(r.key) && <Badge variant="outline">overridden below</Badge>}
                <span className="text-xs text-muted-foreground">{KIND[r.kind]?.label} · {paramsText(r.params)}</span>
                <div className="ml-auto flex gap-1">
                  {((r.scope === 'global' && data.may.global && !businessId) || (r.scope !== 'global' && data.may.business)) && (
                    <>
                      <Button size="sm" variant="ghost" onClick={() => update.mutate({ id: r.id, data: { enabled: !r.enabled } })}>{r.enabled ? 'Switch off' : 'Switch on'}</Button>
                      <Button size="sm" variant="ghost" onClick={() => { setEditing(editing === r.id ? null : r.id); setEditParams(r.params); setEditPriority(r.priority != null ? String(r.priority) : ''); }}>Edit</Button>
                      <Button size="sm" variant="ghost" onClick={async () => { if (await confirmAsk({ title: `Remove “${r.name}”?`, description: r.scope === 'global' ? 'The monitor stops checking every device it covers.' : 'The inherited monitor with this key, if any, applies again.', confirmLabel: 'Remove', destructive: true })) remove.mutate(r.id); }} aria-label={`Remove ${r.name}`}><Trash2 className="h-4 w-4" /></Button>
                    </>
                  )}
                  {businessId && r.scope === 'global' && !overridden.has(r.key) && data.may.business && (
                    <Button size="sm" variant="ghost" onClick={() => override.mutate(r)}>Switch off for this customer</Button>
                  )}
                </div>
              </div>
              {editing === r.id && (
                <div className="mt-2 space-y-2">
                  <ParamFields kind={r.kind} value={editParams} onChange={setEditParams} />
                  <div className="flex gap-2">
                    <select className="rounded-md border bg-background p-1 text-sm" defaultValue={r.severity} id={`sev-${r.id}`}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
                    {r.scope === 'group' && <Input type="number" min={1} max={999} className="w-24" aria-label="Priority" value={editPriority} onChange={(e) => setEditPriority(e.target.value)} />}
                    <Button size="sm" onClick={() => update.mutate({ id: r.id, data: { params: clean(editParams), severity: (document.getElementById(`sev-${r.id}`) as HTMLSelectElement).value as Severity, ...(r.scope === 'group' && editPriority !== '' ? { priority: Number(editPriority) } : {}) } })}>Save</Button>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

function Windows({ businessId, ok, fail }: Props) {
  const qc = useQueryClient();
  const { data, error } = useQuery<Window[]>({ queryKey: ['mon-windows', businessId], queryFn: () => monitoringApi.suppressions(businessId).then((r) => r.data.data), retry: false });
  const refresh = () => { qc.invalidateQueries({ queryKey: ['mon-windows'] }); qc.invalidateQueries({ queryKey: ['alerts'] }); };
  const [reason, setReason] = useState(''); const [hours, setHours] = useState(2); const [keys, setKeys] = useState('');
  const [startsAt, setStartsAt] = useState('');
  const create = useMutation({
    mutationFn: () => {
      const start = startsAt ? new Date(startsAt) : new Date();
      return monitoringApi.createSuppression({
        scope: businessId ? 'business' : 'global', ...(businessId ? { businessId } : {}),
        ruleKeys: keys.split(/[,\s]+/).filter(Boolean), reason,
        ...(startsAt ? { startsAt: start.toISOString() } : {}), endsAt: new Date(start.getTime() + hours * 3_600_000).toISOString(),
      });
    },
    onSuccess: () => { ok('Maintenance window set. Alerts during it are recorded but not notified.'); setReason(''); refresh(); }, onError: fail,
  });
  const revoke = useMutation({ mutationFn: (id: string) => monitoringApi.revokeSuppression(id), onSuccess: () => { ok('Ended. Alerts it held are looked at again now.'); refresh(); }, onError: fail });

  if (error) return <p className="p-4 text-sm text-muted-foreground">{apiError(error).message}</p>;
  return (
    <div className="space-y-4">
      <Card data-testid="mon-window-new">
        <CardHeader><CardTitle className="text-sm">New maintenance window {businessId ? 'for this customer' : 'for every customer'}</CardTitle></CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="text-muted-foreground">
            Holds notifications only. Alerts are still raised and shown here with a <BellOff className="inline h-3 w-3" /> marker, and anything still open when the window ends is notified then.
            This is not containment — to stop changes reaching devices, use Security → Containment.
          </p>
          <FormTemplatePicker id="mon-window" label="Maintenance window template" templates={MAINTENANCE_TEMPLATES} preview={maintenancePreview}
            onApply={(t) => { setReason(t.reason); setHours(t.hours); setKeys(t.ruleKeys.join(', ')); }}
            after="Choose when it starts, then set the window." />
          <div className="grid gap-2 md:grid-cols-4">
            <div className="space-y-1 md:col-span-2"><Label>Reason</Label><Input value={reason} maxLength={300} placeholder="Server room power work" onChange={(e) => setReason(e.target.value)} /></div>
            <div className="space-y-1"><Label>Starts (blank = now)</Label><Input type="datetime-local" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} /></div>
            <div className="space-y-1"><Label>Hours (max 336)</Label><Input type="number" min={1} max={336} value={hours} onChange={(e) => setHours(Number(e.target.value))} /></div>
          </div>
          <div className="space-y-1"><Label>Only these monitor keys (blank = all)</Label><Input value={keys} placeholder="offline, disk-free" onChange={(e) => setKeys(e.target.value)} /></div>
          <Button size="sm" disabled={reason.trim().length < 3 || !(hours > 0) || create.isPending} onClick={() => create.mutate()}>Set window</Button>
        </CardContent>
      </Card>
      <Card data-testid="mon-windows">
        <CardHeader><CardTitle className="text-sm">Windows (current, upcoming and the last 30 days)</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          {data?.length === 0 && <p className="text-muted-foreground">None.</p>}
          {data?.map((w) => (
            <div key={w.id} className="flex flex-wrap items-center gap-2 rounded-md border p-2">
              {w.active ? <Badge>active</Badge> : w.revokedAt ? <Badge variant="outline">ended early</Badge> : new Date(w.startsAt) > new Date() ? <Badge variant="secondary">upcoming</Badge> : <Badge variant="outline">over</Badge>}
              <Badge variant="outline">{w.scopeKey === 'global' ? 'Global' : 'Customer'}</Badge>
              <span>{w.reason}</span>
              <span className="text-xs text-muted-foreground">{fmt(w.startsAt)} → {fmt(w.endsAt)}{w.ruleKeys.length ? ` · ${w.ruleKeys.join(', ')}` : ' · all monitors'}</span>
              {!w.revokedAt && new Date(w.endsAt) > new Date() && <Button size="sm" variant="ghost" className="ml-auto" onClick={() => revoke.mutate(w.id)}>End now</Button>}
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}

function Notify({ businessId, ok, fail }: Props) {
  const qc = useQueryClient();
  const { data, error } = useQuery<Policy>({ queryKey: ['mon-policy', businessId], queryFn: () => monitoringApi.policy(businessId).then((r) => r.data.data), retry: false });
  const scope: 'global' | 'business' = businessId ? 'business' : 'global';
  const current = data ? (scope === 'business' ? data.business : data.global) : null;
  const may = !!data && (scope === 'global' ? data.may.global : data.may.business);
  const [draft, setDraft] = useState<{ levels: Level[]; ticketing: { enabled: boolean; minSeverity: Severity } } | null>(null);
  const edit = draft ?? { levels: current?.levels ?? [], ticketing: current?.ticketing ?? { enabled: false, minSeverity: 'CRITICAL' as Severity } };
  // 0.102 (UX P0-5, F-4): offering alerts to ClientSt0r needs a peer. With
  // none on this server the control is left out, not drawn disabled
  // (STANDALONE_REQUIREMENTS.md S-2); a policy that already offers them keeps
  // it, with the reason, so the setting can be seen and turned off.
  const integration = useQuery({ queryKey: ['integrations-status'], queryFn: () => integrationsApi.status().then((r) => r.data.data), staleTime: 60_000, retry: false });
  const peer = integration.data?.clientst0r;
  const showTicketing = !!peer?.configured || edit.ticketing.enabled;
  const ticketingWhy = !peer ? null : !peer.configured ? 'No ClientSt0r peer is configured on this server, so nothing is offered. Untick and save to clear it.'
    : !peer.readable ? 'The ClientSt0r peers file could not be loaded, so nothing is offered until it is fixed.' : null;
  const save = useMutation({
    mutationFn: () => monitoringApi.setPolicy({ scope, ...(businessId ? { businessId } : {}), ticketing: edit.ticketing, levels: edit.levels.map((l) => ({ ...l, destinations: l.destinations.map(wire) })) }),
    onSuccess: () => { ok('Notification policy saved.'); setDraft(null); qc.invalidateQueries({ queryKey: ['mon-policy'] }); }, onError: fail,
  });
  const setLevels = (levels: Level[]) => setDraft({ ...edit, levels });
  const { data: mail } = useQuery<{ enabled: boolean }>({ queryKey: ['email-status'], queryFn: () => emailApi.status().then((r) => r.data.data), retry: false });
  // Confirmed recipients of this policy's scope: the only addresses an email destination may name.
  const { data: book } = useQuery<{ recipients: EmailRecipientView[] }>({
    queryKey: ['email-recipients', scope, businessId], queryFn: () => emailApi.recipients(scope, businessId).then((r) => r.data.data), retry: false, enabled: may,
  });
  const confirmed = (book?.recipients ?? []).filter((r) => r.verified);
  const askNotify = useAsks('monitoring.notify');
  const setDest = (i: number, k: number, d: Dest) => setLevels(edit.levels.map((x, j) => (j === i ? { ...x, destinations: x.destinations.map((y, m) => (m === k ? d : y)) } : x)));

  if (error) return <p className="p-4 text-sm text-muted-foreground">{apiError(error).message}</p>;
  if (!data) return <p className="p-4 text-sm text-muted-foreground">Loading…</p>;
  return (
    <Card data-testid="mon-policy">
      <CardHeader><CardTitle className="text-sm">Who is notified {businessId ? 'for this customer' : '— global default'}</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          In effect{businessId ? ' here' : ''}: <strong>{data.effective === 'business' ? "this customer's own policy" : data.effective === 'global' ? 'the global policy' : 'nothing — alerts are recorded but nobody is notified'}</strong>.
          Each level fires once an alert has been open that many minutes and is not acknowledged. Destinations receive a JSON POST
          (Slack/Teams-style incoming webhooks and ticketing relays work). {businessId ? 'A customer destination must be https on a public host name.' : ''}
          {' '}An email destination is one of the confirmed addresses below; the email says only the alert, the device, the customer and a link.
          {askNotify ? ' Saving asks you to confirm it is you: a destination receives alert text, including computer names.' : ' A destination receives alert text, including computer names.'}
        </p>
        <EmailOffNotice enabled={mail?.enabled} />
        {!may && <p className="text-muted-foreground">Only {businessId ? 'a Business Owner of this customer or the MSP' : 'the MSP'} can change this; addresses are shown shortened.</p>}
        {may && (
          <FormTemplatePicker id="mon-policy" label="Notification template" templates={NOTIFY_TEMPLATES} preview={notifyPreview}
            onApply={(t) => setLevels(t.levels.map((l) => ({ afterMinutes: l.afterMinutes, minSeverity: l.minSeverity, destinations: [{ label: '', url: '' }] })))}
            after="Name who is told at each level, then save. Until you do, nobody is notified by these levels." />
        )}
        {edit.levels.map((l, i) => (
          <div key={i} className="space-y-2 rounded-md border p-3">
            <strong className="block">Level {i + 1}</strong>
            <div className="flex flex-wrap items-end gap-2">
              <div className="space-y-1"><Label>After minutes</Label><Input className="w-28" type="number" min={0} disabled={!may} value={l.afterMinutes} onChange={(e) => setLevels(edit.levels.map((x, j) => (j === i ? { ...x, afterMinutes: Number(e.target.value) } : x)))} /></div>
              <div className="space-y-1"><Label>At least</Label>
                <select className="rounded-md border bg-background p-2" disabled={!may} value={l.minSeverity} onChange={(e) => setLevels(edit.levels.map((x, j) => (j === i ? { ...x, minSeverity: e.target.value as Severity } : x)))}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
              </div>
              {may && <Button size="sm" variant="ghost" onClick={() => setLevels(edit.levels.filter((_, j) => j !== i))} aria-label={`Remove escalation level ${i + 1}`}><Trash2 className="h-4 w-4" /></Button>}
            </div>
            {l.destinations.map((d, k) => (
              <div key={k} className="flex flex-wrap gap-2">
                <select aria-label="Destination type" className="rounded-md border bg-background p-2" disabled={!may} value={isEmail(d) ? 'email' : 'webhook'}
                  onChange={(e) => setDest(i, k, e.target.value === 'email' ? { label: d.label, recipientId: confirmed[0]?.id ?? '' } : { label: d.label, url: '' })}>
                  <option value="webhook">Webhook</option>
                  <option value="email">Email</option>
                </select>
                <Input className="w-40" placeholder="Label" disabled={!may} value={d.label} onChange={(e) => setDest(i, k, { ...d, label: e.target.value })} />
                {isEmail(d) ? (
                  may ? (
                    <select aria-label="Recipient" className="min-w-0 flex-1 rounded-md border bg-background p-2" value={d.recipientId} onChange={(e) => setDest(i, k, { label: d.label, recipientId: e.target.value })}>
                      {!confirmed.some((r) => r.id === d.recipientId) && <option value={d.recipientId}>{d.email ? `${d.email} (not confirmed)` : 'Choose a confirmed address'}</option>}
                      {confirmed.map((r) => <option key={r.id} value={r.id}>{r.address}{r.label ? ` — ${r.label}` : ''}</option>)}
                    </select>
                  ) : <span className="self-center">{d.email ?? 'an address that was removed'}{d.confirmed === false ? ' (not confirmed)' : ''}</span>
                ) : (
                  <Input className="min-w-0 flex-1" placeholder="https://hooks.example.com/…" disabled={!may} value={d.url} data-secret onChange={(e) => setDest(i, k, { label: d.label, url: e.target.value })} />
                )}
                {may && <Button size="sm" variant="ghost" onClick={() => setLevels(edit.levels.map((x, j) => (j === i ? { ...x, destinations: x.destinations.filter((_, m) => m !== k) } : x)))}>Remove</Button>}
              </div>
            ))}
            {may && isEmailHint(l) && confirmed.length === 0 && <p className="text-xs text-muted-foreground">No confirmed address yet: add one under Email recipients and confirm it first.</p>}
            {may && l.destinations.length < 5 && <Button size="sm" variant="outline" onClick={() => setLevels(edit.levels.map((x, j) => (j === i ? { ...x, destinations: [...x.destinations, { label: '', url: '' }] } : x)))}>Add destination</Button>}
          </div>
        ))}
        {may && edit.levels.length < 4 && (
          <Button size="sm" variant="outline" onClick={() => setLevels([...edit.levels, { afterMinutes: edit.levels.length ? edit.levels[edit.levels.length - 1].afterMinutes + 30 : 0, minSeverity: 'WARNING', destinations: [{ label: '', url: '' }] }])}>
            <Plus className="mr-1 h-4 w-4" />Add escalation level
          </Button>
        )}
        {showTicketing && <div className="flex flex-wrap items-center gap-2 rounded-md border p-3" data-testid="notify-ticketing">
          <label className="flex items-center gap-2"><input type="checkbox" disabled={!may} checked={edit.ticketing.enabled} onChange={(e) => setDraft({ ...edit, ticketing: { ...edit.ticketing, enabled: e.target.checked } })} />Offer alerts to ClientSt0r for a ticket, at least</label>
          <select className="rounded-md border bg-background p-1" disabled={!may} value={edit.ticketing.minSeverity} onChange={(e) => setDraft({ ...edit, ticketing: { ...edit.ticketing, minSeverity: e.target.value as Severity } })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
          <span className="text-xs text-muted-foreground">ClientSt0r decides whether to open one, and links it back.</span>
          {ticketingWhy && <p className="w-full text-xs text-muted-foreground" data-testid="notify-ticketing-why">{ticketingWhy}</p>}
        </div>}
        {may && (
          <div className="flex gap-2">
            <Button disabled={!draft || save.isPending} onClick={() => save.mutate()}>{`Save${reauthSuffix(askNotify)}`}</Button>
            {draft && <Button variant="ghost" onClick={() => setDraft(null)}>Discard changes</Button>}
          </div>
        )}
        {current && <p className="text-xs text-muted-foreground">Last changed {fmt(current.updatedAt)}.</p>}
      </CardContent>
    </Card>
  );
}

type TicketRule = { scopeKey: string; enabled: boolean; minSeverity: Severity; kinds: MonitorKindId[]; enabledAt: string | null; updatedAt: string };
type TicketPolicy = {
  global: TicketRule | null; business: TicketRule | null; effective: 'business' | 'global' | 'none';
  may: { global: boolean; business: boolean }; kinds: MonitorKindId[];
  limits: { perBusinessPerHour: number; maxAttempts: number; backoffMinutes: number[] };
};

/**
 * 0.55: automatic PSA tickets. "Create a ticket in the PSA when an alert of
 * at least this severity (optionally only these kinds) opens." Sent through
 * the PSA connector under Administration → PSA / ticketing, after the alert's
 * notify hold, never in a maintenance window or under a notifications pause.
 */
function AutoTickets({ businessId, ok, fail }: Props) {
  const confirmAsk = useConfirm();
  const qc = useQueryClient();
  const { data, error } = useQuery<TicketPolicy>({ queryKey: ['mon-ticket-policy', businessId], queryFn: () => monitoringApi.ticketPolicy(businessId).then((r) => r.data.data), retry: false });
  const scope: 'global' | 'business' = businessId ? 'business' : 'global';
  const current = data ? (scope === 'business' ? data.business : data.global) : null;
  const may = !!data && (scope === 'global' ? data.may.global : data.may.business);
  const [draft, setDraft] = useState<{ enabled: boolean; minSeverity: Severity; kinds: MonitorKindId[] } | null>(null);
  const edit = draft ?? { enabled: current?.enabled ?? false, minSeverity: current?.minSeverity ?? 'CRITICAL', kinds: current?.kinds ?? [] };
  const ask = useAsks('monitoring.autoticket');
  const refresh = () => { setDraft(null); qc.invalidateQueries({ queryKey: ['mon-ticket-policy'] }); };
  const save = useMutation({
    mutationFn: () => monitoringApi.setTicketPolicy({ scope, ...(businessId ? { businessId } : {}), ...edit }),
    onSuccess: () => { ok(edit.enabled ? 'Automatic tickets are on. Alerts that open from now on are ticketed.' : 'Automatic tickets are off here.'); refresh(); }, onError: fail,
  });
  const remove = useMutation({
    mutationFn: () => monitoringApi.removeTicketPolicy(scope, businessId),
    onSuccess: () => { ok(businessId ? 'Removed. The platform rule applies to this customer again.' : 'Removed.'); refresh(); }, onError: fail,
  });
  if (error) return <p className="p-4 text-sm text-muted-foreground">{apiError(error).message}</p>;
  if (!data) return null;
  const inEffect = data.effective === 'business' ? data.business : data.effective === 'global' ? data.global : null;
  const whose = data.effective === 'business' ? "this customer's rule" : 'the platform rule';
  const toggleKind = (k: MonitorKindId, on: boolean) => setDraft({ ...edit, kinds: on ? [...edit.kinds, k] : edit.kinds.filter((x) => x !== k) });
  return (
    <Card data-testid="mon-ticket-policy">
      <CardHeader><CardTitle className="text-sm">Automatic tickets {businessId ? 'for this customer' : '— platform default'}</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          Opens one ticket in your PSA (Settings → <Link className="underline" href="/settings/psa">PSA / ticketing</Link>) when an alert of at least the chosen severity opens.
          It waits for the alert’s notification hold, never tickets an alert in a maintenance window or while notifications are paused, and only tickets alerts that open after it is switched on.
          The ticket carries what “Create ticket” on that alert would: the alert, the device and the customer, and a link back. At most {data.limits.perBusinessPerHour} sends per customer an hour;
          a failed send is tried again {data.limits.maxAttempts - 1} times (after {data.limits.backoffMinutes.join(', ')} minutes).
          {businessId ? ' A rule here replaces the platform rule for this customer.' : ' A customer can set its own rule, which replaces this one there.'}
        </p>
        <p>
          In effect{businessId ? ' here' : ''}:{' '}
          <strong>
            {inEffect
              ? inEffect.enabled
                ? `on — ${inEffect.minSeverity.toLowerCase()} and above${inEffect.kinds.length ? `, ${inEffect.kinds.length} kind${inEffect.kinds.length === 1 ? '' : 's'}` : ''} (${whose})`
                : `off (${whose})`
              : 'nothing — no alert opens a ticket'}
          </strong>.
        </p>
        {!may && <p className="text-muted-foreground">Only {businessId ? 'a Business Owner of this customer or the MSP' : 'the MSP'} can change this.</p>}
        <div className="flex flex-wrap items-center gap-3 rounded-md border p-3">
          <label className="flex items-center gap-2"><input type="checkbox" disabled={!may} checked={edit.enabled} data-testid="mon-ticket-enabled" onChange={(e) => setDraft({ ...edit, enabled: e.target.checked })} />Open a ticket when an alert of at least</label>
          <select aria-label="Minimum severity" className="rounded-md border bg-background p-1" disabled={!may} value={edit.minSeverity} onChange={(e) => setDraft({ ...edit, minSeverity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
          <span>opens</span>
        </div>
        <div className="space-y-1">
          <Label>Only these kinds (none ticked = every kind)</Label>
          <div className="grid gap-1 md:grid-cols-3">
            {data.kinds.map((k) => (
              <label key={k} className="flex items-center gap-2"><input type="checkbox" disabled={!may} checked={edit.kinds.includes(k)} onChange={(e) => toggleKind(k, e.target.checked)} />{KIND[k]?.label ?? k}</label>
            ))}
          </div>
        </div>
        {may && (
          <div className="flex flex-wrap gap-2">
            <Button disabled={!draft || save.isPending} onClick={() => save.mutate()}>{`Save${reauthSuffix(ask)}`}</Button>
            {draft && <Button variant="ghost" onClick={() => setDraft(null)}>Discard changes</Button>}
            {current && (
              <Button variant="ghost" disabled={remove.isPending} onClick={async () => { if (await confirmAsk(businessId ? { title: 'Remove this customer’s rule?', description: 'The platform rule applies here again.', confirmLabel: 'Remove', destructive: true } : { title: 'Remove the platform rule?', description: 'Customers without their own rule are left with none.', confirmLabel: 'Remove', destructive: true })) remove.mutate(); }}>
                {`Remove${reauthSuffix(ask)}`}
              </Button>
            )}
          </div>
        )}
        {current && <p className="text-xs text-muted-foreground">Last changed {fmt(current.updatedAt)}{current.enabled && current.enabledAt ? ` · on since ${fmt(current.enabledAt)}` : ''}.</p>}
      </CardContent>
    </Card>
  );
}

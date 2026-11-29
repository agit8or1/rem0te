'use client';

import * as React from 'react';
import { RestartOptions, defaultRestart, restartAtBody, restartParams, type RestartValue } from '@/components/endpoints/restart-options';
import { Download, FolderMinus, FolderPlus, Loader2, Pencil, Power, RefreshCw, ShieldCheck, Trash2, UploadCloud, Wrench, X } from 'lucide-react';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { useAsks } from '@/lib/confirm-policy';
import { BULK_MAX, bulkApi, describeRule, deviceGroupsApi, refusalMessage } from './api';
import { restartWindowsApi } from '@/lib/api-client';
import type { BulkAction, BulkResponse, DeviceGroup, DeviceRule, SortKey } from './types';
import { useConfirm } from '@/components/providers/confirm-provider';

const ACTION_LABEL: Record<BulkAction, string> = {
  'group.add': 'Add to group',
  'group.remove': 'Remove from group',
  'inventory.refresh': 'Refresh inventory',
  'client.update': 'Queue RustDesk client update',
  'agent.update': 'Update agent',
  'agent.migrate': 'Upgrade to full agent',
  'restart.schedule': 'Schedule restart',
};

/**
 * The bar shown while rows are selected (0.33), or while the list is filtered
 * by a rule group (0.34, `target`): then every button acts on the group's
 * members, which the server works out when the request runs — as this viewer
 * sees them, at most 200. Every button is a request the server re-checks per
 * computer; the result dialog lists what it refused and why. There is
 * deliberately no bulk connect, archive, delete or approved action.
 */
export function BulkBar({
  selected, target, groups, isPlatformAdmin, canEdit = false, sort, dir, onClear, onDone,
}: {
  selected: Map<string, string>;
  /** Act on this group's current members instead of the selection. */
  target?: { id: string; name: string; count: number | null };
  groups: DeviceGroup[];
  isPlatformAdmin: boolean;
  /** computers:edit: the agent actions (0.34). The server re-checks per computer. */
  canEdit?: boolean;
  sort: SortKey;
  dir: 'asc' | 'desc';
  onClear: () => void;
  onDone: (r: BulkResponse) => void;
}) {
  const { toast } = useToast();
  const [busy, setBusy] = React.useState<string | null>(null);
  const [groupId, setGroupId] = React.useState('');
  const [migrateOpen, setMigrateOpen] = React.useState(false);
  const [reason, setReason] = React.useState('');
  // 0.54: Schedule restart — one signed restart plan per computer, the Actions tab's own request.
  const [restartOpen, setRestartOpen] = React.useState(false);
  const [restartReason, setRestartReason] = React.useState('');
  const [restartOpts, setRestartOpts] = React.useState<RestartValue>(() => defaultRestart({}));
  // 0.60: Restart window… — no automatic restarts, or inherit, for the selection (its own route, not /endpoints/bulk).
  const [windowOpen, setWindowOpen] = React.useState(false);
  const [windowMode, setWindowMode] = React.useState<'off' | 'inherit'>('off');
  const askWindow = useAsks('restart.window');
  const ids = [...selected.keys()];
  const askMigrate = useAsks('agent.migrate');
  // Only a static group can be added to or removed from; a rule group's members follow its rule.
  const manageable = groups.filter((g) => g.may.manage && g.kind !== 'rule' && g.id !== target?.id);

  async function run(action: BulkAction) {
    setBusy(action);
    try {
      const dest = action.startsWith('group.') ? groupId : undefined;
      const why = action === 'agent.migrate' ? reason.trim() : action === 'restart.schedule' ? restartReason.trim() : undefined;
      const restart = action === 'restart.schedule' ? { ...restartParams(restartOpts), ...restartAtBody(restartOpts) } : undefined;
      onDone(target ? await bulkApi.runOnGroup(action, target.id, dest, why, restart) : await bulkApi.run(action, ids, dest, why, restart));
      if (action === 'agent.migrate') { setMigrateOpen(false); setReason(''); }
      if (action === 'restart.schedule') { setRestartOpen(false); setRestartReason(''); setRestartOpts(defaultRestart({})); }
    } catch (e) {
      toast({ title: `${ACTION_LABEL[action]} refused`, description: await refusalMessage(e, 'The request failed.'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  }

  async function setRestartWindow() {
    setBusy('restart.window');
    try {
      const r = (await restartWindowsApi.bulk(ids, windowMode)).data?.data as { results: { endpointId: string; ok: boolean; reason?: string }[] };
      const refused = r.results.filter((x) => !x.ok);
      toast({
        title: windowMode === 'off' ? 'No automatic restarts' : 'Inherit restart window',
        description: `${r.results.length - refused.length} of ${r.results.length} done.${refused.length ? ` Refused: ${refused.slice(0, 3).map((x) => `${selected.get(x.endpointId) ?? 'a device'} — ${x.reason}`).join('; ')}${refused.length > 3 ? '…' : ''}` : ''}`,
        variant: refused.length ? 'destructive' : undefined,
      });
      setWindowOpen(false);
    } catch (e) {
      toast({ title: 'Restart window refused', description: await refusalMessage(e, 'The request failed.'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  }

  async function exportSelection() {
    setBusy('export');
    try {
      const { blob, filename, rows, notExported } = await bulkApi.exportCsv(ids, sort, dir);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({
        title: `Exported ${rows} device${rows === 1 ? '' : 's'}`,
        description: `${notExported ? `${notExported} selected device${notExported === 1 ? ' is' : 's are'} no longer visible to you and ${notExported === 1 ? 'was' : 'were'} left out. ` : ''}The export is recorded in the audit log.`,
      });
    } catch (e) {
      toast({ title: 'Export refused', description: await refusalMessage(e, 'The export failed.'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  }

  const spin = (k: string) => (busy === k ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : null);
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-md border border-primary/40 bg-primary/5 px-3 py-2 text-sm" role="region" aria-label="Bulk actions">
      {target ? (
        <span className="font-medium" title="The server works out the members when you click, as you see them; at most 200.">
          Rule group “{target.name}”: {target.count === null ? 'members' : `${target.count} device${target.count === 1 ? '' : 's'}`} now
        </span>
      ) : (
        <>
          <span className="font-medium">{selected.size} selected</span>
          {selected.size >= BULK_MAX && <span className="text-xs text-muted-foreground">(the most one request can act on)</span>}
        </>
      )}
      <span className="mx-1 h-5 w-px bg-border" aria-hidden />
      {manageable.length > 0 && (
        <>
          <Select value={groupId || '__none__'} onValueChange={(v) => setGroupId(v === '__none__' ? '' : v)}>
            <SelectTrigger className="h-8 w-[180px]" aria-label="Group for the bulk action"><SelectValue placeholder="Pick a group" /></SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">Pick a group…</SelectItem>
              {manageable.map((g) => <SelectItem key={g.id} value={g.id}>{g.name}{g.business?.name ? ` · ${g.business.name}` : ''}</SelectItem>)}
            </SelectContent>
          </Select>
          <Button size="sm" variant="outline" className="h-8" disabled={!groupId || !!busy} onClick={() => run('group.add')}
            title={target ? 'Copies the devices that match the rule now into that static group; later matches are not added.' : undefined}>
            {spin('group.add') ?? <FolderPlus className="h-4 w-4 mr-1.5" />}{target ? 'Copy into' : 'Add'}
          </Button>
          {!target && (
            <Button size="sm" variant="outline" className="h-8" disabled={!groupId || !!busy} onClick={() => run('group.remove')}>
              {spin('group.remove') ?? <FolderMinus className="h-4 w-4 mr-1.5" />}Remove
            </Button>
          )}
          <span className="mx-1 h-5 w-px bg-border" aria-hidden />
        </>
      )}
      <Button size="sm" variant="outline" className="h-8" disabled={!!busy} onClick={() => run('inventory.refresh')}
        title="Asks each device to re-collect its inventory and re-check its pending updates (Windows Update, or the Linux or macOS package list) on its next heartbeat (up to three minutes). Counts toward your limit on distinct devices.">
        {spin('inventory.refresh') ?? <RefreshCw className="h-4 w-4 mr-1.5" />}Refresh inventory
      </Button>
      {isPlatformAdmin && (
        <Button size="sm" variant="outline" className="h-8" disabled={!!busy} onClick={() => run('client.update')}
          title="Queues a RustDesk client update for each device that is behind, on its next heartbeat. Archived, Linux and contained devices are refused.">
          {spin('client.update') ?? <UploadCloud className="h-4 w-4 mr-1.5" />}Queue client update
        </Button>
      )}
      {canEdit && (
        <>
          <Button size="sm" variant="outline" className="h-8" disabled={!!busy} onClick={() => run('agent.update')}
            title="Re-runs the current standard installer on each standard Windows device (signed agents: checks the signed repository now). Keeps the enrolment and RustDesk settings. Linux and macOS are refused: re-run their installer on the device.">
            {spin('agent.update') ?? <Wrench className="h-4 w-4 mr-1.5" />}Update agent
          </Button>
          <Button size="sm" variant="outline" className="h-8" disabled={!!busy} onClick={() => setMigrateOpen(true)}
            title={`Moves each standard Windows device to the full (signed) agent. Needs ${askMigrate ? 'a fresh sign-in and ' : ''}a reason; each device is checked on its own.`}>
            <ShieldCheck className="h-4 w-4 mr-1.5" />Upgrade to full agent…
          </Button>
          <Button size="sm" variant="outline" className="h-8" disabled={!!busy} onClick={() => setRestartOpen(true)} data-testid="bulk-restart"
            title="Requests an approved restart (windows.reboot.schedule) for each Windows device, now or at a time. Each is its own signed plan, checked on its own. At most 200.">
            <Power className="h-4 w-4 mr-1.5" />Schedule restart…
          </Button>
          {!target && (
            <Button size="sm" variant="outline" className="h-8" disabled={!!busy} onClick={() => setWindowOpen(true)} data-testid="bulk-restart-window"
              title="Set these devices to no automatic restarts, or back to inheriting their restart window (device group or customer). A window itself is set on the customer page or a device's Patches tab.">
              <Power className="h-4 w-4 mr-1.5" />Restart window…
            </Button>
          )}
        </>
      )}
      <Dialog open={windowOpen} onOpenChange={(o) => { if (!o && busy !== 'restart.window') setWindowOpen(false); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>Restart window for {selected.size} device{selected.size === 1 ? '' : 's'}</DialogTitle>
            <DialogDescription>
              A device&apos;s own setting wins over its device group&apos;s and its customer&apos;s. Each device is checked on its own and
              recorded in the audit log. To give devices a window, set it on their customer, a device group, or a device&apos;s Patches tab.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 text-sm">
            <label className="flex items-start gap-2"><input type="radio" name="bulk-window" checked={windowMode === 'off'} onChange={() => setWindowMode('off')} data-testid="bulk-restart-window-off" />
              <span><strong>No automatic restarts</strong> — nothing restarts these devices on its own. Takes effect at once.</span></label>
            <label className="flex items-start gap-2"><input type="radio" name="bulk-window" checked={windowMode === 'inherit'} onChange={() => setWindowMode('inherit')} data-testid="bulk-restart-window-inherit" />
              <span><strong>Inherit</strong> — remove each device&apos;s own setting, so its device group&apos;s or customer&apos;s window applies. {askWindow ? 'This can let them restart, so it asks you to confirm it is you.' : ''}</span></label>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setWindowOpen(false)} disabled={busy === 'restart.window'}>Cancel</Button>
            <Button onClick={setRestartWindow} disabled={!!busy} data-testid="bulk-restart-window-submit">{busy === 'restart.window' && <Loader2 className="h-4 w-4 mr-1.5 animate-spin" />}Apply</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={restartOpen} onOpenChange={(o) => { if (!o && busy !== 'restart.schedule') setRestartOpen(false); }}>
        <DialogContent className="max-h-[85vh] max-w-lg overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{target ? `Schedule a restart of the devices in ${target.name}?` : `Schedule a restart of ${selected.size} device${selected.size === 1 ? '' : 's'}?`}</DialogTitle>
            <DialogDescription>
              Each device gets its own approved restart plan, exactly as if it were requested from its Actions tab: in signed mode each one
              awaits approval on the approval signer; in direct mode it is signed at once. Devices that cannot take it (offline for too long,
              not on the signed agent, another restart already open, a containment pause) are refused one by one with the reason. A group is
              resolved now, as you see it, and at most 200 devices.
            </DialogDescription>
          </DialogHeader>
          <RestartOptions id="bulk-restart" value={restartOpts} onChange={setRestartOpts} zones={{}} />
          <div className="space-y-1.5">
            <Label htmlFor="bulk-restart-reason" className="text-xs">Reason (recorded in the audit log and shown to the approvers)</Label>
            <Input id="bulk-restart-reason" maxLength={400} value={restartReason} onChange={(e) => setRestartReason(e.target.value)} placeholder="e.g. Ticket 42: finish this month's updates" data-testid="bulk-restart-reason" />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRestartOpen(false)} disabled={busy === 'restart.schedule'}>Cancel</Button>
            <Button onClick={() => run('restart.schedule')} disabled={restartReason.trim().length < 3 || !!busy} data-testid="bulk-restart-submit">
              {spin('restart.schedule')}Request restarts
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={migrateOpen} onOpenChange={(o) => { if (!o && busy !== 'agent.migrate') setMigrateOpen(false); }}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{target ? `Upgrade the devices in ${target.name} to full agent?` : `Upgrade ${selected.size} device${selected.size === 1 ? '' : 's'} to full agent?`}</DialogTitle>
            <DialogDescription>
              The full agent is the signed agent. Each standard Windows device is handed, once, the portal’s migration script. It downloads the signed agent,
              checks it against the digest the signed repository publishes, and runs <code>migrate</code>, which keeps the
              enrolment, device secret and RustDesk configuration. After that the device runs only signed code. Devices
              that cannot be moved are refused one by one with the reason.{askMigrate ? ' You will be asked to confirm it is you.' : ''}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="bulk-migrate-reason" className="text-xs">Reason (recorded in the audit log)</Label>
            <Input id="bulk-migrate-reason" maxLength={400} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. moving the Acme fleet to signed updates" />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setMigrateOpen(false)} disabled={busy === 'agent.migrate'}>Cancel</Button>
            <Button onClick={() => run('agent.migrate')} disabled={reason.trim().length < 3 || !!busy}>
              {spin('agent.migrate')}Request upgrade
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {!target && (
        <Button size="sm" variant="outline" className="h-8" disabled={!!busy} onClick={exportSelection} title="Download the selected devices as CSV. Recorded in the audit log.">
          {spin('export') ?? <Download className="h-4 w-4 mr-1.5" />}Export selection
        </Button>
      )}
      <Button size="sm" variant="ghost" className="h-8 sm:ml-auto" onClick={onClear}><X className="h-4 w-4 mr-1" />{target ? 'Clear group filter' : 'Clear selection'}</Button>
    </div>
  );
}

/** What the server did with each selected computer, refusals first. */
export function BulkResultDialog({ result, onClose }: { result: BulkResponse | null; onClose: () => void }) {
  const refused = result?.results.filter((r) => !r.ok) ?? [];
  const unchanged = result?.results.filter((r) => r.ok && r.unchanged) ?? [];
  return (
    <Dialog open={!!result} onOpenChange={(o) => { if (!o) onClose(); }}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{result ? ACTION_LABEL[result.action] : ''}{result?.group ? ` · ${result.group.name}` : ''}</DialogTitle>
          <DialogDescription>
            {result?.target ? `On “${result.target.name}”: ${result.target.resolved} device${result.target.resolved === 1 ? '' : 's'} when the request ran. ` : ''}
            {result ? `${result.succeeded} of ${result.requested} done${unchanged.length ? ` (${unchanged.length} needed nothing)` : ''}; ${result.refused} refused.` : ''}
            {result?.action === 'inventory.refresh' && result.succeeded ? ' Each one collects on its next heartbeat, up to three minutes away.' : ''}
            {result?.action === 'client.update' && result.succeeded ? ' Each queued update goes on that device’s next heartbeat.' : ''}
            {result?.action === 'agent.update' && result.succeeded ? ' Each one runs on that device’s next heartbeat.' : ''}
            {result?.action === 'agent.migrate' && result.succeeded ? ' Follow them on Devices → Agent migrations.' : ''}
            {result?.action === 'restart.schedule' && result.succeeded ? ' Follow them on Automation → Tasks; until a restart reaches its device it can be canceled there.' : ''}
          </DialogDescription>
        </DialogHeader>
        {refused.length > 0 ? (
          <div className="max-h-[50vh] overflow-y-auto rounded-md border">
            <table className="w-full text-sm">
              <thead><tr className="border-b bg-muted/50"><th className="text-left px-3 py-2 font-medium">Device</th><th className="text-left px-3 py-2 font-medium">Why not</th></tr></thead>
              <tbody className="divide-y">
                {refused.map((r) => (
                  <tr key={r.endpointId}>
                    <td className="px-3 py-2 align-top whitespace-nowrap">{r.name ?? <span className="text-muted-foreground">Not visible to you</span>}</td>
                    <td className="px-3 py-2 align-top text-muted-foreground">{r.reason ?? r.code}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <p className="text-sm text-muted-foreground">Nothing was refused.</p>}
        <DialogFooter><Button onClick={onClose}>Close</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** Create, rename and delete a business's device groups. The server decides who may (owner, whole-business technician, MSP). */
export function GroupsDialog({
  open, onOpenChange, groups, businessId, businessLabel, canCreate, onChanged, currentRule, siteName, onShow,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  groups: DeviceGroup[];
  /** The business new groups go into; undefined = the caller's own (the server pins it). */
  businessId?: string;
  businessLabel: string | null;
  canCreate: boolean;
  onChanged: () => void;
  /** The list's current filters as a rule (0.34), offered to replace a rule group's rule. Empty = none to offer. */
  currentRule: DeviceRule;
  siteName: (id: string) => string | undefined;
  /** Filter the list by this group. */
  onShow: (id: string) => void;
}) {
  const confirmAsk = useConfirm();
  const hasRule = Object.keys(currentRule).length > 0;
  const { toast } = useToast();
  const [name, setName] = React.useState('');
  const [editing, setEditing] = React.useState<{ id: string; name: string } | null>(null);
  const [busy, setBusy] = React.useState(false);

  async function act(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    try { await fn(); toast({ title: done }); onChanged(); } catch (e) {
      toast({ title: 'Refused', description: await refusalMessage(e, 'The change failed.'), variant: 'destructive' });
    } finally { setBusy(false); }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>Device groups</DialogTitle>
          <DialogDescription>
            Groups of one customer’s devices, for filtering the list and acting on them together. A <strong>static</strong> group
            holds the devices put in it; a <strong>rule</strong> group holds whichever devices match its rule right now, worked out
            each time — make one with Views → Save filters as a rule group. A device can be in several groups of its customer.
            Groups grant no access to anything. Changes are recorded in the audit log.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2 max-h-[45vh] overflow-y-auto">
          {groups.length === 0 && <p className="text-sm text-muted-foreground">No groups yet.</p>}
          {groups.map((g) => (
            <div key={g.id} className="flex items-center gap-2 rounded-md border px-3 py-2 text-sm">
              {editing?.id === g.id ? (
                <Input className="h-8" autoFocus maxLength={60} value={editing.name} onChange={(e) => setEditing({ id: g.id, name: e.target.value })}
                  onKeyDown={(e) => { if (e.key === 'Enter' && editing.name.trim()) act(() => deviceGroupsApi.update(g.id, { name: editing.name.trim() }), 'Group renamed').then(() => setEditing(null)); }} />
              ) : (
                <div className="min-w-0 flex-1">
                  <p className="font-medium truncate">
                    {g.name}
                    {g.kind === 'rule' && <span className="ml-2 rounded border px-1 py-px text-xs font-normal text-muted-foreground">Rule</span>}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {g.members === null
                      ? 'Selects by alerts, which you cannot see'
                      : `${g.members} ${g.kind === 'rule' ? 'matching now' : `visible member${g.members === 1 ? '' : 's'}`}`}
                    {g.business?.name ? ` · ${g.business.name}` : ''}{g.legacy ? ' · made before 0.33, not editable here' : ''}
                  </p>
                  {g.kind === 'rule' && (
                    <p className="text-xs text-muted-foreground truncate" title={g.rule ? describeRule(g.rule, siteName) : undefined}>
                      {g.ruleReadable === false ? 'Rule unreadable — it matches nothing until it is replaced.' : g.rule ? describeRule(g.rule, siteName) : ''}
                    </p>
                  )}
                </div>
              )}
              {editing?.id !== g.id && <Button size="sm" variant="ghost" onClick={() => { onShow(g.id); onOpenChange(false); }}>Show</Button>}
              {g.may.manage && (editing?.id === g.id ? (
                <Button size="sm" variant="ghost" onClick={() => setEditing(null)}>Cancel</Button>
              ) : (
                <>
                  {g.kind === 'rule' && hasRule && (
                    <Button size="sm" variant="ghost" disabled={busy} title={`Replace the rule with the current filters: ${describeRule(currentRule, siteName)}`}
                      onClick={async () => { if (await confirmAsk({ title: `Replace the rule of “${g.name}”?`, description: `The new rule: ${describeRule(currentRule, siteName)}. Membership follows it at once.`, confirmLabel: 'Replace rule' })) act(() => deviceGroupsApi.update(g.id, { rule: currentRule }), 'Rule updated'); }}>
                      Use current filters
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" aria-label={`Rename ${g.name}`} disabled={busy} onClick={() => setEditing({ id: g.id, name: g.name })}><Pencil className="h-3.5 w-3.5" /></Button>
                  <Button size="sm" variant="ghost" aria-label={`Delete ${g.name}`} disabled={busy}
                    onClick={async () => { if (await confirmAsk({ title: `Delete the group “${g.name}”?`, description: `Its devices stay where they are${g.kind === 'rule' ? '' : '; they just leave the group'}.`, confirmLabel: 'Delete group', destructive: true })) act(() => deviceGroupsApi.remove(g.id), 'Group deleted'); }}>
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </>
              ))}
            </div>
          ))}
        </div>
        {canCreate ? (
          <div className="flex gap-2">
            <Input placeholder={`New static group${businessLabel ? ` in ${businessLabel}` : ''}, e.g. Front desk`} maxLength={60} value={name} onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && name.trim()) act(() => deviceGroupsApi.create({ name: name.trim(), businessId }), 'Group created').then(() => setName('')); }} />
            <Button disabled={!name.trim() || busy} onClick={() => act(() => deviceGroupsApi.create({ name: name.trim(), businessId }), 'Group created').then(() => setName(''))}>Create</Button>
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">
            {businessId === undefined && businessLabel === null
              ? 'Pick a customer filter first: a group belongs to one customer.'
              : 'Groups are managed by a Business Owner, a technician with computers:edit over the whole customer, or the MSP.'}
          </p>
        )}
        <DialogFooter><Button variant="outline" onClick={() => onOpenChange(false)}>Close</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

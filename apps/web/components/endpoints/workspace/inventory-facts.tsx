'use client';

import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Pencil } from 'lucide-react';
import { endpointsApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { apiError } from '@/components/security-controls/shared';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import {
  BILLING_EXCLUSION_LABEL, BILLING_EXCLUSION_NOTE_MAX, BILLING_EXCLUSIONS, INVENTORY_STATE_LABEL, INVENTORY_STATE_TONE, INVENTORY_STATES,
  inventoryStateHelp, RETIRED_REASON_LABEL, type BillingExclusion, type InventoryState, type RetiredReason,
} from '@/lib/inventory-state';

/**
 * 0.279 (§286, dm.inventory-state, dm.billing-exclusion): the device page's
 * inventory facts, in the Assignment card. The state comes from the server
 * (GET /endpoints/:id `inventoryState`, derived in common/inventory-state.ts);
 * nothing here decides it. A retired device says why and since when.
 */
export function InventoryStateValue({ ep }: { ep: Record<string, unknown> }) {
  const raw = ep.inventoryState as string | undefined;
  if (!raw || !(INVENTORY_STATES as readonly string[]).includes(raw)) return <>—</>;
  const state = raw as InventoryState;
  const days = typeof ep.inventoryStaleDays === 'number' ? ep.inventoryStaleDays : null;
  const reason = ep.retiredReason as RetiredReason | null | undefined;
  const at = typeof ep.retiredAt === 'string' ? ep.retiredAt : null;
  return (
    <span className="inline-flex flex-col items-end gap-0.5" data-testid="device-inventory-state" data-state={state}>
      <StatusBadge tone={INVENTORY_STATE_TONE[state]} label={INVENTORY_STATE_LABEL[state]} title={inventoryStateHelp(state, days)} />
      {state === 'retired' && (
        <span className="text-xs text-muted-foreground" data-testid="device-retired-reason" data-reason={reason ?? 'archived'}>
          {RETIRED_REASON_LABEL[reason ?? 'archived'] ?? 'Archived'}{at ? <> · since {formatDate(at)}</> : ' · time not recorded'}
        </span>
      )}
      {state === 'stale' && days && <span className="text-xs text-muted-foreground">No report for over {days} day{days === 1 ? '' : 's'}</span>}
    </span>
  );
}

/**
 * The billing exclusion: a note for whoever counts billable devices. It never
 * changes management, monitoring, patching or access, and never deletes
 * anything; ClientSt0r decides what is billed. Edited with Edit computers;
 * every change is audited, and the note is stored redacted.
 */
export function BillingExclusionValue({ endpointId, ep }: { endpointId: string; ep: Record<string, unknown> }) {
  const { can } = usePermissions();
  const qc = useQueryClient();
  const { toast } = useToast();
  const current = ((ep.billingExclusion as string) ?? 'none') as BillingExclusion;
  const note = typeof ep.billingExclusionNote === 'string' ? ep.billingExclusionNote : '';
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState<BillingExclusion>(current);
  const [text, setText] = useState('');

  const save = useMutation({
    mutationFn: () => endpointsApi.setBillingExclusion(endpointId, { exclusion: value, note: value === 'none' ? null : text.trim() || null }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['endpoint', endpointId] });
      qc.invalidateQueries({ queryKey: ['device-list'] });
      setOpen(false);
      const redacted = (r.data?.data?.redacted as string[] | undefined) ?? [];
      toast({ title: 'Billing exclusion saved', description: redacted.length ? 'Part of the note looked like a credential or an address and was removed.' : undefined });
    },
  });
  const label = BILLING_EXCLUSION_LABEL[current] ?? current;
  const editable = can(CAP.COMPUTERS_EDIT);

  return (
    <span className="inline-flex items-start justify-end gap-1" data-testid="device-billing-exclusion" data-exclusion={current}>
      <span className="inline-flex flex-col items-end gap-0.5">
        {current === 'none' ? <span>{label}</span> : <StatusBadge tone="info" label={`Excluded: ${label}`} />}
        {current !== 'none' && note && <span className="text-xs text-muted-foreground max-w-xs" data-testid="device-billing-note">{note}</span>}
      </span>
      {editable && (
        <Button type="button" size="sm" variant="ghost" className="h-7 w-7 p-0" data-testid="billing-exclusion-edit"
          aria-label="Change the billing exclusion" title="Change the billing exclusion"
          onClick={() => { setValue(current); setText(note); save.reset(); setOpen(true); }}>
          <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
        </Button>
      )}
      {editable && (
        <Dialog open={open} onOpenChange={setOpen}>
          <DialogContent data-testid="billing-exclusion-dialog">
            <DialogHeader>
              <DialogTitle>Billing exclusion</DialogTitle>
              <DialogDescription>
                A note for whoever counts billable devices, such as a lab machine or a spare. It changes nothing about how this
                device is managed, monitored or patched, and deletes nothing. The change is recorded in the audit log.
              </DialogDescription>
            </DialogHeader>
            <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
              <div className="space-y-1">
                <Label htmlFor="billing-exclusion-value">Exclusion</Label>
                <select id="billing-exclusion-value" className="h-9 w-full rounded-md border bg-background px-2 text-sm" value={value}
                  onChange={(e) => setValue(e.target.value as BillingExclusion)} data-testid="billing-exclusion-select">
                  {BILLING_EXCLUSIONS.map((x) => <option key={x} value={x}>{BILLING_EXCLUSION_LABEL[x]}</option>)}
                </select>
              </div>
              {value !== 'none' && (
                <div className="space-y-1">
                  <Label htmlFor="billing-exclusion-note">Note <span className="font-normal text-muted-foreground">(optional)</span></Label>
                  <Input id="billing-exclusion-note" value={text} maxLength={BILLING_EXCLUSION_NOTE_MAX} onChange={(e) => setText(e.target.value)}
                    aria-describedby="billing-exclusion-note-hint" data-testid="billing-exclusion-note" />
                  <p id="billing-exclusion-note-hint" className="text-xs text-muted-foreground">
                    One line, up to {BILLING_EXCLUSION_NOTE_MAX} characters. Anything that looks like a password, key or address is removed.
                  </p>
                </div>
              )}
              {save.error && <p className="text-sm text-status-critical" role="alert">{apiError(save.error).message}</p>}
              <DialogFooter>
                <Button type="button" variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
                <Button type="submit" disabled={save.isPending} data-testid="billing-exclusion-save">Save</Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>
      )}
    </span>
  );
}

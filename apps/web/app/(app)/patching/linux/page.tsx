'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { businessesApi } from '@/lib/api-client';
import { useLocationSearch } from '@/lib/client-hooks';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { Label } from '@/components/ui/label';
import { LinuxPendingApprovals, LinuxRulesEditor } from '@/components/patching/linux-updates';
import { LinuxPackageCustomerPanel } from '@/components/patching/linux-package-actions';
import { LinuxMaintenanceCalendar, LinuxMaintenancePolicies } from '@/components/patching/linux-maintenance';
import { LinuxRebootPolicyEditor, LinuxRebootsPanel, LinuxRingsPanel } from '@/components/patching/linux-reboots';

/**
 * Linux patching (0.258, §260, roadmap `pm.linux-approvals-console`): one
 * customer's pending Linux approvals and its approval rules. A tab of the
 * Patching hub (nav-model.ts). 0.259 (§261): the customer's recent package
 * actions and "Install all eligible" for chosen devices, each a signed plan
 * through the approval signer (linux-package-actions.tsx).
 *
 * 0.260 (§262, pm.linux-schedule-console): the customer's maintenance
 * schedules, their assignments and the maintenance calendar.
 *
 * 0.261 (§263, `pm.linux-maintenance-console`): its Linux deployment rings,
 * upcoming and past reboots, and its reboot policy (linux-reboots.tsx).
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

export default function LinuxPatchingPage() {
  const perms = usePermissions();
  const { can, isLoading: permsLoading, isPlatformAdmin, businessId: own, technician } = perms;
  const [picked, setPicked] = useState('');
  // 0.301 (pm.linux-pending-indicator): the pending-approvals indicator and the work queue link here with ?businessId=.
  const linked = new URLSearchParams(useLocationSearch()).get('businessId') ?? '';
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  if (!can(CAP.COMPUTERS_VIEW)) return permissionGate(permsLoading, false) === 'checking' ? <div className="p-6"><PermissionChecking /></div> : <div className="p-6 text-sm text-muted-foreground">You need View devices to see Linux patching.</div>;
  const businessId = picked || (isPlatformAdmin ? linked : '') || technician?.businessId || own || '';

  return (
    <div className="p-4 md:p-6 space-y-4">
      <PageHeader title="Linux patching" description="Updates the Linux management worker reported that wait for a person, the approval rules that decide the rest, the maintenance schedules that decide when, and package actions: every install is an exact, previewed transaction run by the worker only once it is approved." />
      {isPlatformAdmin && (
        <div className="max-w-sm">
          <Label className="text-xs" htmlFor="linux-customer">Customer</Label>
          <select id="linux-customer" className={selectClass} value={businessId} onChange={(e) => setPicked(e.target.value)}>
            <option value="">Choose a customer…</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}
      {businessId ? (
        <div key={businessId} className="space-y-4">
          <LinuxPendingApprovals businessId={businessId} />
          <LinuxPackageCustomerPanel businessId={businessId} />
          <LinuxRingsPanel businessId={businessId} />
          <LinuxRebootsPanel businessId={businessId} />
          <LinuxRulesEditor businessId={businessId} />
          <LinuxMaintenancePolicies businessId={businessId} />
          <LinuxMaintenanceCalendar businessId={businessId} />
          <LinuxRebootPolicyEditor businessId={businessId} />
        </div>
      ) : <p className="text-sm text-muted-foreground">Choose a customer.</p>}
    </div>
  );
}

'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { businessesApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { Label } from '@/components/ui/label';
import { FeatureUpgradeConsole } from '@/components/patching/feature-upgrades';
import { mayPropose } from '@/lib/feature-upgrades';

/**
 * Feature upgrades (0.247, §246, roadmap `pm.feature-upgrade-console`): the
 * feature upgrade policies of one customer, proposing one, and each device's
 * eligibility. A tab of the Patching hub (nav-model.ts). What a policy does
 * in this release is said in the server's own words on every policy shown.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

export default function FeatureUpgradesPage() {
  const perms = usePermissions();
  const { can, isLoading: permsLoading, isPlatformAdmin, businessId: own, technician } = perms;
  const [picked, setPicked] = useState('');
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  if (!can(CAP.COMPUTERS_VIEW)) return permissionGate(permsLoading, false) === 'checking' ? <div className="p-6"><PermissionChecking /></div> : <div className="p-6 text-sm text-muted-foreground">You need View devices to see feature upgrades.</div>;
  const businessId = picked || technician?.businessId || own || '';

  return (
    <div className="p-4 md:p-6">
      <PageHeader title="Feature upgrades" description="Which devices meet the requirements for a Windows 11 feature update, judged only from what each one reported, and feature upgrade policies, approved on the approval signer like any patch policy." />

      {isPlatformAdmin && (
        <div className="mb-4 max-w-sm">
          <Label className="text-xs" htmlFor="fu-customer">Customer</Label>
          <select id="fu-customer" className={selectClass} value={businessId} onChange={(e) => setPicked(e.target.value)}>
            <option value="">Choose a customer…</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}

      {businessId
        ? <FeatureUpgradeConsole key={businessId} businessId={businessId} mayCreate={mayPropose(perms)} />
        : <p className="text-sm text-muted-foreground">Choose a customer.</p>}
    </div>
  );
}

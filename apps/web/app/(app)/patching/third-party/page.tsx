'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { businessesApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { Label } from '@/components/ui/label';
import { ThirdPartyCustomerPanel } from '@/components/patching/third-party-updates';
import { CuratedFeedCard, ThirdPartySignedPolicyCard } from '@/components/patching/third-party-signed-policy';

/**
 * Third-party updates (0.264, §267, roadmap `pm.third-party-patching`): one
 * customer's curated applications on its Windows devices, each "Update
 * available", "Current" or "Unknown", the customer's setting (off by default;
 * each application manual, automatic in the maintenance window, or excluded),
 * deferrals, and updates for chosen devices. A tab of the Patching hub
 * (nav-model.ts). Every update is a signed plan through the approval signer.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

export default function ThirdPartyUpdatesPage() {
  const perms = usePermissions();
  const { can, isLoading: permsLoading, isPlatformAdmin, businessId: own, technician } = perms;
  const [picked, setPicked] = useState('');
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  if (!can(CAP.COMPUTERS_VIEW)) return permissionGate(permsLoading, false) === 'checking' ? <div className="p-6"><PermissionChecking /></div> : <div className="p-6 text-sm text-muted-foreground">You need View devices to see third-party updates.</div>;
  const businessId = picked || technician?.businessId || own || '';

  return (
    <div className="p-4 md:p-6 space-y-4">
      <PageHeader title="Third-party updates" description="The curated catalog's applications (Chrome, Firefox, Acrobat Reader, Zoom and others) on Windows devices, compared with the newest version in the winget index. An update installs exactly that version, hash-pinned and publisher-checked on the device, as a signed plan approved on the approval signer, and counts as done only when a later inventory shows it." />
      {isPlatformAdmin && (
        <div className="max-w-sm">
          <Label className="text-xs" htmlFor="tp-customer-pick">Customer</Label>
          <select id="tp-customer-pick" className={selectClass} value={businessId} onChange={(e) => setPicked(e.target.value)}>
            <option value="">Choose a customer…</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}
      {businessId ? <ThirdPartyCustomerPanel key={businessId} businessId={businessId} /> : <p className="text-sm text-muted-foreground">Choose a customer.</p>}
      {/* 0.317 (§328): the policy approved once on the approval signer, and (Platform Admins) the curated version feed. */}
      {businessId && <ThirdPartySignedPolicyCard key={`sp-${businessId}`} businessId={businessId} />}
      {isPlatformAdmin && <CuratedFeedCard />}
    </div>
  );
}

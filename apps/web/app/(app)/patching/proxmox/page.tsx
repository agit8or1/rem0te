'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { businessesApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { Label } from '@/components/ui/label';
import { ProxmoxClusters } from '@/components/patching/proxmox';

/**
 * Proxmox VE (0.275, §278–§280, roadmap `pve.console`): one customer's
 * Proxmox VE clusters and standalone hosts as their nodes' signed
 * discoveries show them, the rolling maintenance of a cluster one node at a
 * time, and its containers (LXC Method B, or Method A where Rem0te's worker
 * runs inside one). A tab of the Patching hub (nav-model.ts).
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

export default function ProxmoxPage() {
  const perms = usePermissions();
  const { can, isLoading: permsLoading, isPlatformAdmin, businessId: own, technician } = perms;
  const [picked, setPicked] = useState('');
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  if (!can(CAP.COMPUTERS_VIEW)) return permissionGate(permsLoading, false) === 'checking' ? <div className="p-6"><PermissionChecking /></div> : <div className="p-6 text-sm text-muted-foreground">You need View devices to see Proxmox VE.</div>;
  const businessId = picked || technician?.businessId || own || '';
  return (
    <div className="p-4 md:p-6 space-y-4">
      <PageHeader title="Proxmox VE" description="Clusters, nodes and guests as the Linux management worker on each node reads them, rolling maintenance one node at a time that halts on any failure, and container patching from the node or from inside the container, never both." />
      {isPlatformAdmin && (
        <div className="max-w-sm">
          <Label className="text-xs" htmlFor="proxmox-customer">Customer</Label>
          <select id="proxmox-customer" className={selectClass} value={businessId} onChange={(e) => setPicked(e.target.value)}>
            <option value="">Choose a customer…</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}
      {businessId ? <ProxmoxClusters key={businessId} businessId={businessId} /> : <p className="text-sm text-muted-foreground">Choose a customer.</p>}
    </div>
  );
}

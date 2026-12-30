'use client';

import { useQuery } from '@tanstack/react-query';
import { businessesApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { LinuxOverview } from '@/components/patching/linux-overview';

/**
 * Linux patching overview (0.277, §283, §284, roadmap `pm.linux-dashboard`):
 * every customer this person sees at once (a Platform Admin may narrow it to
 * one), across the programme's batches: compliance, reboots, rings, Proxmox
 * rolling maintenance, backups, failed steps, notices and the maintenance
 * calendar, with the CSV export and the print view. A tab of the Patching hub
 * (nav-model.ts). Read only.
 */
export default function LinuxOverviewPage() {
  const perms = usePermissions();
  const { can, isLoading: permsLoading, isPlatformAdmin, businessId: own, technician } = perms;
  const { data: businesses = null } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  if (!can(CAP.COMPUTERS_VIEW)) return permissionGate(permsLoading, false) === 'checking' ? <div className="p-6"><PermissionChecking /></div> : <div className="p-6 text-sm text-muted-foreground">You need View devices to see the Linux overview.</div>;
  return (
    <div className="p-4 md:p-6 space-y-4">
      <PageHeader title="Linux overview" description="Every customer's Linux patching at once: compliance with unknown counted apart, reboots, rings, Proxmox VE maintenance, backups, failed steps, notices and the maintenance calendar. The CSV export and the print view are recorded in the audit log." />
      <LinuxOverview businessId={isPlatformAdmin ? '' : technician?.businessId || own || ''} customers={isPlatformAdmin ? businesses : null} />
    </div>
  );
}

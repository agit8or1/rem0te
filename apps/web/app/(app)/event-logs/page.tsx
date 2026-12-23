'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { businessesApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { Label } from '@/components/ui/label';
import { EventLogSearch } from '@/components/monitoring/event-log-search';

/**
 * Monitoring → Event log search (0.265, §268, roadmap `mon.event-log-search`):
 * one search across the stored event records of every device the caller may
 * read event logs on. A Platform Admin may search every customer or pick one.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

export default function EventLogSearchPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin, businessId: own, technician } = usePermissions();
  const [picked, setPicked] = useState('');
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  if (!can(CAP.COMPUTERS_EVENT_LOGS)) {
    return permissionGate(permsLoading, false) === 'checking'
      ? <div className="p-6"><PermissionChecking /></div>
      : <div className="p-6 text-sm text-muted-foreground">You need Read event logs to search event logs.</div>;
  }
  const businessId = isPlatformAdmin ? picked : technician?.businessId || own || '';

  return (
    <div className="p-4 md:p-6">
      <PageHeader title="Event log search" description="Search the Windows event records the server already stores, across every device you can read event logs on." />
      {isPlatformAdmin && (
        <div className="mb-4 max-w-sm">
          <Label className="text-xs" htmlFor="els-customer">Customer</Label>
          <select id="els-customer" className={selectClass} value={picked} onChange={(e) => setPicked(e.target.value)}>
            <option value="">Every customer</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}
      <EventLogSearch key={businessId || 'all'} businessId={businessId} />
    </div>
  );
}

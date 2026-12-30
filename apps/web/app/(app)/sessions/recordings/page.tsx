'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { businessesApi, sessionRecordingsApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { useLocationSearch } from '@/lib/client-hooks';
import { scopeParam } from '@/lib/scope-param';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { ErrorState } from '@/components/common/error-state';
import { Label } from '@/components/ui/label';
import { RecordingsTable } from '@/components/sessions/recordings';
import type { RecordingRow } from '@/lib/session-recordings';

/**
 * Remote support → Session recordings (0.262, §265): every recording the
 * viewer may watch, newest first. A tab of the Remote support hub
 * (nav-model.ts), shown with View session recordings. The server decides
 * what is listed (a technician sees the devices of their grant); this page
 * only narrows by customer and state.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';
const STATES: [string, string][] = [['', 'Every state'], ['RECORDING', 'Recording'], ['COMPLETE', 'Complete'], ['INCOMPLETE', 'Incomplete'], ['EXPIRED', 'Expired'], ['DELETED', 'Deleted']];

function apiMessage(e: unknown) {
  const m = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  return typeof m === 'string' ? m : undefined;
}

export default function SessionRecordingsPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const search = useLocationSearch();
  const linked = scopeParam(search);
  const [picked, setPicked] = useState<string | null>(null);
  const [state, setState] = useState('');
  const businessId = picked ?? linked ?? '';
  const allowed = can(CAP.RECORDINGS_VIEW);
  const { data: businesses = [] } = useQuery({
    // The shell's customer selector reads the same list under this key (header-menus.tsx): one request per page.
    queryKey: ['businesses', 'context-list'],
    enabled: isPlatformAdmin,
    staleTime: 5 * 60_000,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const list = useQuery<{ recordings: RecordingRow[]; storage: { available: boolean } }>({
    queryKey: ['session-recordings', businessId, state],
    enabled: allowed,
    queryFn: () => sessionRecordingsApi.list({ businessId: businessId || undefined, state: state || undefined, take: 200 }).then((r) => r.data?.data),
    retry: false,
  });

  if (!allowed) {
    return (
      <div className="p-4 md:p-6">
        {permissionGate(permsLoading, false) === 'checking'
          ? <PermissionChecking />
          : <p className="text-sm text-muted-foreground">You need View session recordings to see this page.</p>}
      </div>
    );
  }
  const rows = list.data?.recordings ?? [];
  return (
    <div className="p-4 md:p-6 space-y-4" data-testid="session-recordings-page">
      <PageHeader title="Session recordings"
        description="Remote sessions recorded on the device by the signed Windows agent: timed JPEG still frames, not video; no audio. Every playback and download is in the audit log." />
      <div className="flex flex-wrap gap-3">
        {isPlatformAdmin && (
          <div className="w-full max-w-xs space-y-1">
            <Label htmlFor="recordings-customer">Customer</Label>
            <select id="recordings-customer" className={selectClass} value={businessId} onChange={(e) => setPicked(e.target.value)}>
              <option value="">Every customer</option>
              {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
            </select>
          </div>
        )}
        <div className="w-full max-w-xs space-y-1">
          <Label htmlFor="recordings-state">State</Label>
          <select id="recordings-state" className={selectClass} value={state} onChange={(e) => setState(e.target.value)}>
            {STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </div>
      </div>
      {list.isError ? (
        <ErrorState title="The recordings could not be loaded." detail={apiMessage(list.error)} retry={() => { void list.refetch(); }} retrySafe />
      ) : list.isLoading ? (
        <p className="text-sm text-muted-foreground" role="status">Loading…</p>
      ) : rows.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="recordings-empty">
          {state ? 'No recordings in this state.' : 'No sessions have been recorded.'}
          {!list.data?.storage.available && ' This server cannot keep recordings: storage is not configured (Settings → General → Session recording says why).'}
        </p>
      ) : (
        <>
          <RecordingsTable rows={rows} label="Session recordings" />
          <p className="text-xs text-muted-foreground">
            {rows.length === 200 ? 'The latest 200 recordings.' : `${rows.length} recording${rows.length === 1 ? '' : 's'}.`} Incomplete means part of the
            recording is missing or did not verify; the state says why. Unknown is never shown as complete.
          </p>
        </>
      )}
    </div>
  );
}

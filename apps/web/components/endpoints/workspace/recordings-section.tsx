'use client';

import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { sessionRecordingsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { RecordingsTable } from '@/components/sessions/recordings';
import type { RecordingRow } from '@/lib/session-recordings';

/**
 * A device's session recordings, on its History tab (0.262, §265). Drawn
 * only for a viewer with View session recordings (the caller decides): the
 * recordings of this device, and the device key its recordings are signed
 * with, pinned by the first one. Forget key is offered only when the server
 * says this viewer may (a Business Owner or the MSP): the next recording
 * then pins whatever key it is signed with, so it is asked first.
 */

type KeyView = { pinned: { keyFingerprint: string; pinnedAt: string } | null; canForget: boolean };

function apiMessage(e: unknown, fallback: string) {
  const m = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  return typeof m === 'string' ? m : fallback;
}

export function DeviceRecordingsSection({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const list = useQuery<{ recordings: RecordingRow[] }>({
    queryKey: ['session-recordings', 'device', endpointId],
    queryFn: () => sessionRecordingsApi.list({ endpointId, take: 20 }).then((r) => r.data?.data),
    retry: false,
  });
  const key = useQuery<KeyView>({
    queryKey: ['session-recording-key', endpointId],
    queryFn: () => sessionRecordingsApi.deviceKey(endpointId).then((r) => r.data?.data),
    retry: false,
  });
  const forget = useMutation({
    mutationFn: () => sessionRecordingsApi.forgetKey(endpointId),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['session-recording-key', endpointId] });
      toast({ title: 'Key forgotten', description: 'The next recording pins the key it is signed with. This is in the audit log.' });
    },
    onError: (e) => toast({ title: 'Not forgotten', description: apiMessage(e, 'The key was not forgotten.'), variant: 'destructive' }),
  });
  const askForget = async () => {
    const ok = await confirmAsk({
      title: 'Forget this device’s recording key?',
      description: 'Do this only when the device’s agent was reinstalled and signs with a new key. Until a recording pins a key again, a recording signed with any device key is accepted as this device’s first. Recordings already made keep the key they were made with.',
      confirmLabel: 'Forget key',
      destructive: true,
    });
    if (ok) forget.mutate();
  };

  const rows = list.data?.recordings ?? [];
  return (
    <Card id="history-recordings" data-testid="device-recordings">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardTitle className="text-sm">Session recordings</CardTitle>
          <Link href="/sessions/recordings" className="text-xs underline text-muted-foreground hover:text-foreground">All recordings</Link>
        </div>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {list.isError ? (
          <p role="alert" className="text-status-critical">{apiMessage(list.error, 'The recordings could not be loaded.')}</p>
        ) : list.isLoading ? (
          <p className="text-muted-foreground" role="status">Loading…</p>
        ) : rows.length === 0 ? (
          <p className="text-muted-foreground" data-testid="device-recordings-empty">No sessions on this device have been recorded.</p>
        ) : (
          <RecordingsTable rows={rows} showDevice={false} showCustomer={false} label="Session recordings of this device" />
        )}
        <p className="text-xs text-muted-foreground">Timed JPEG still frames, not video; no audio. Every playback and download is in the audit log.</p>
        {key.data && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3" data-testid="device-recording-key">
            {key.data.pinned ? (
              <div className="min-w-0">
                <p className="font-medium">Recording key</p>
                <p className="text-xs text-muted-foreground">
                  Recordings from this device are signed with the key <code className="break-all font-mono text-xs text-foreground" data-testid="device-recording-key-fingerprint">{key.data.pinned.keyFingerprint}</code>,
                  pinned by its first recording on {formatDate(key.data.pinned.pinnedAt)}. A recording signed with another key is kept but can never be complete.
                </p>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">No recording key is pinned for this device: its first recording pins the key it is signed with.</p>
            )}
            {key.data.canForget && (
              <Button size="sm" variant="outline" onClick={() => { void askForget(); }} disabled={forget.isPending} data-testid="device-recording-forget-key">Forget key…</Button>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

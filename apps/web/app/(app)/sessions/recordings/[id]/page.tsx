'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Pause, Play, SkipBack, Trash2 } from 'lucide-react';
import { sessionRecordingsApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { PageHeader } from '@/components/common/page-header';
import { ErrorState } from '@/components/common/error-state';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { RecordingStateBadge, durationWords } from '@/components/sessions/recordings';
import {
  MODE_LABEL, attendedWords, chainLooksWhole, clock, frameAt, parseSegment, sizeWords, timelineLength,
  type RecordingDetail, type RecordingSegmentInfo,
} from '@/lib/session-recordings';

/**
 * One session recording (0.262, §265): its state in words, the player, the
 * chain's facts, and Download evidence.
 *
 * Opening the player asks the server for a playback grant (POST …/playback
 * {kind:'view'}), which writes the audit row; every segment is then read
 * with that grant, one at a time, parsed here ("R0SEG1\n" then
 * [offsetMs u32 BE][length u32 BE][JPEG]…), and each JPEG becomes an object
 * URL shown in an <img> at its offset. The URLs are revoked when the page
 * goes. A segment that cannot be read is said, and the rest still play.
 * Download evidence asks for a download grant (its own audit row) and lets
 * the browser fetch the bundle itself.
 */

type Frame = { offsetMs: number; url: string; seq: number };
type SegStatus = 'ok' | 'failed';
type Loaded = { frames: Frame[]; status: Record<number, SegStatus>; errors: { seq: number; message: string }[]; done: boolean };

function apiMessage(e: unknown, fallback: string) {
  const m = (e as { response?: { data?: unknown } })?.response?.data;
  // A segment's error answer arrives as an ArrayBuffer (responseType), so read it as JSON here.
  if (m instanceof ArrayBuffer) {
    try { const j = JSON.parse(new TextDecoder().decode(m)) as { message?: unknown }; if (typeof j.message === 'string') return j.message; } catch { /* not JSON */ }
    return fallback;
  }
  const msg = (m as { message?: unknown } | undefined)?.message;
  return typeof msg === 'string' ? msg : fallback;
}

/** Reads every kept segment in order with the grant and turns its frames into object URLs, revoked on unmount. */
function useSegmentFrames(id: string, accessId: string | undefined, segs: RecordingSegmentInfo[]): Loaded {
  const [loaded, setLoaded] = useState<Loaded>({ frames: [], status: {}, errors: [], done: false });
  useEffect(() => {
    if (!accessId) return;
    const ctrl = new AbortController();
    const urls: string[] = [];
    (async () => {
      for (const s of segs) {
        if (ctrl.signal.aborted) return;
        try {
          const r = await sessionRecordingsApi.segment(id, s.seq, accessId, ctrl.signal);
          const buf = r.data;
          const p = parseSegment(buf);
          if (!p.ok) throw new Error(`Segment ${s.seq} could not be read here: ${p.message}.`);
          const fr = p.frames.map((f) => {
            const url = URL.createObjectURL(new Blob([new Uint8Array(buf, f.start, f.length)], { type: 'image/jpeg' }));
            urls.push(url);
            return { offsetMs: f.offsetMs, url, seq: s.seq };
          });
          if (ctrl.signal.aborted) return;
          setLoaded((prev) => ({
            ...prev,
            frames: [...prev.frames, ...fr].sort((a, b) => a.offsetMs - b.offsetMs),
            status: { ...prev.status, [s.seq]: 'ok' },
          }));
        } catch (e) {
          if (ctrl.signal.aborted) return;
          const message = e instanceof Error && !(e as { response?: unknown }).response ? e.message : apiMessage(e, `Segment ${s.seq} could not be read.`);
          setLoaded((prev) => ({ ...prev, status: { ...prev.status, [s.seq]: 'failed' }, errors: [...prev.errors, { seq: s.seq, message }] }));
        }
      }
      if (!ctrl.signal.aborted) setLoaded((prev) => ({ ...prev, done: true }));
    })();
    return () => {
      ctrl.abort();
      for (const u of urls) URL.revokeObjectURL(u);
    };
  }, [id, accessId, segs]);
  return loaded;
}

function Player({ rec }: { rec: RecordingDetail }) {
  // One grant per opening, written with its audit row. Never refetched: a second
  // request would be a second audited playback.
  const grant = useQuery<{ accessId: string; expiresAt: string }>({
    queryKey: ['session-recording-grant', rec.id],
    queryFn: () => sessionRecordingsApi.playback(rec.id, 'view').then((r) => r.data?.data),
    staleTime: Infinity, gcTime: 0, retry: false,
    refetchOnWindowFocus: false, refetchOnReconnect: false, refetchOnMount: false,
  });
  const segs = useMemo(() => rec.segmentList.filter((s) => s.stored), [rec.segmentList]);
  const loaded = useSegmentFrames(rec.id, grant.data?.accessId, segs);
  const total = timelineLength(rec.durationMs, rec.segmentList, rec.fps);
  const offsets = useMemo(() => loaded.frames.map((f) => f.offsetMs), [loaded.frames]);
  const [t, setT] = useState(0);
  const [playing, setPlaying] = useState(false);
  const tRef = useRef(0);
  const view = useRef({ offsets: [] as number[], done: false, total });
  useEffect(() => { view.current = { offsets, done: loaded.done, total }; }, [offsets, loaded.done, total]);

  useEffect(() => {
    if (!playing) return;
    let raf = 0;
    let last = performance.now();
    const tick = (now: number) => {
      const dt = now - last;
      last = now;
      const v = view.current;
      const loadedTo = v.offsets.length ? v.offsets[v.offsets.length - 1] : -1;
      let next = tRef.current + dt;
      // Waiting for the next segment: hold at the last frame read so far.
      if (!v.done && next > loadedTo + 1000) next = Math.max(tRef.current, loadedTo);
      if (next >= v.total) {
        tRef.current = v.total;
        setT(v.total);
        setPlaying(false);
        return;
      }
      tRef.current = next;
      setT(next);
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [playing]);

  const seek = (ms: number) => { const v = Math.min(Math.max(0, ms), total); tRef.current = v; setT(v); };
  const togglePlay = () => {
    if (playing) { setPlaying(false); return; }
    if (tRef.current >= total) seek(0);
    setPlaying(true);
  };

  if (grant.isError) {
    return <ErrorState title="This recording cannot be played." detail={apiMessage(grant.error, 'The server did not grant playback.')} testId="recording-grant-error" />;
  }
  const idx = frameAt(offsets, t);
  const frame = idx >= 0 ? loaded.frames[idx] : null;
  const okCount = Object.values(loaded.status).filter((s) => s === 'ok').length;
  const failed = loaded.errors.length;
  const waiting = playing && !loaded.done && (offsets.length === 0 || t > offsets[offsets.length - 1] + 1000 - 1);
  const allFailed = loaded.done && okCount === 0;

  return (
    <div className="space-y-3" data-testid="recording-player">
      <div className="flex min-h-48 items-center justify-center overflow-hidden rounded-md border bg-muted">
        {frame ? (
          <img src={frame.url} alt={`The device's screen at ${clock(frame.offsetMs)} into the recording`} className="max-h-[70vh] w-full object-contain" data-testid="recording-frame" data-offset={frame.offsetMs} />
        ) : (
          <p className="p-6 text-sm text-muted-foreground" role="status">
            {allFailed ? 'None of this recording’s segments could be read.' : grant.isLoading ? 'Asking the server for playback…' : 'Reading the first segment…'}
          </p>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" onClick={togglePlay} disabled={okCount === 0} data-testid="recording-play">
          {playing ? <Pause className="h-4 w-4" aria-hidden="true" /> : <Play className="h-4 w-4" aria-hidden="true" />}
          <span className="ml-1">{playing ? 'Pause' : 'Play'}</span>
        </Button>
        <Button size="sm" variant="outline" onClick={() => seek(0)} aria-label="Back to the start">
          <SkipBack className="h-4 w-4" aria-hidden="true" />
        </Button>
        <span className="text-sm tabular-nums" data-testid="recording-time">{clock(t)} / {clock(total)}</span>
        {waiting && <span className="text-xs text-muted-foreground" role="status">Waiting for the next segment…</span>}
      </div>
      <div className="space-y-1">
        <label htmlFor="recording-scrubber" className="text-xs text-muted-foreground">Position in the recording</label>
        <input id="recording-scrubber" type="range" min={0} max={total} step={100} value={Math.round(t)} className="w-full"
          aria-valuetext={`${clock(t)} of ${clock(total)}`} onChange={(e) => seek(Number(e.target.value))} data-testid="recording-scrubber" />
        {/* Segment boundaries, read or not: decorative; the sentence below says the same in words. */}
        <div className="relative h-3 w-full rounded bg-muted" aria-hidden="true" data-testid="recording-segments-bar">
          {rec.segmentList.map((s) => {
            const st = loaded.status[s.seq];
            const left = (s.startMs / total) * 100;
            const width = Math.max(0.5, ((s.endMs - s.startMs + 1000 / Math.max(1, rec.fps)) / total) * 100);
            return (
              <span key={s.seq} className={`absolute top-0 h-3 border-l-2 border-background ${st === 'ok' ? 'bg-status-success-base' : st === 'failed' ? 'bg-status-critical-base' : 'bg-muted-foreground/40'}`}
                style={{ left: `${left}%`, width: `${Math.min(width, 100 - left)}%` }} data-seq={s.seq} data-status={st ?? 'pending'} />
            );
          })}
        </div>
        <p className="text-xs text-muted-foreground" data-testid="recording-load-state">
          {segs.length} segment{segs.length === 1 ? '' : 's'}: {okCount} read{failed ? `, ${failed} could not be read` : ''}{loaded.done ? '.' : ', reading the rest…'}
          {' '}Frames recorded at {rec.fps} per second; not video; no audio. A frame stays on screen until the screen changed.
        </p>
        {rec.state === 'RECORDING' && <p className="text-xs text-muted-foreground">Still recording: this plays the segments received when you opened it. Open it again for later ones.</p>}
      </div>
      {loaded.errors.length > 0 && (
        <ul className="space-y-1 rounded-md border border-status-critical-base/30 bg-status-critical-soft p-3 text-sm" data-testid="recording-segment-errors">
          {loaded.errors.map((e) => <li key={e.seq}><span className="font-medium text-status-critical">Segment {e.seq} could not be read.</span> {e.message}</li>)}
        </ul>
      )}
    </div>
  );
}

function Fact({ term, children, testId }: { term: string; children: React.ReactNode; testId?: string }) {
  return (
    <div className="grid gap-0.5 sm:grid-cols-[12rem_1fr] sm:gap-3" data-testid={testId}>
      <dt className="text-muted-foreground">{term}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

function Facts({ rec }: { rec: RecordingDetail }) {
  const chain = chainLooksWhole(rec.segmentList);
  return (
    <Card>
      <CardHeader className="pb-3"><CardTitle className="text-sm">What the chain shows</CardTitle></CardHeader>
      <CardContent className="space-y-4 text-sm">
        <dl className="space-y-2" data-testid="recording-facts">
          <Fact term="Segments" testId="recording-fact-segments">
            {rec.segments} kept, {rec.frames} frames, {sizeWords(rec.bytes)}. Each was verified against its signed statement and the segment before it when it arrived.
            {' '}{rec.segmentList.length > 0 && (chain.whole ? 'The list reads as one unbroken chain.' : `The list does not read as one chain: ${chain.problem}.`)}
          </Fact>
          <Fact term="End statement" testId="recording-fact-end">
            {rec.endVerified ? 'Received and verified.' : rec.state === 'RECORDING' ? 'Not yet: still recording.' : 'Not received, or did not verify.'}
            {rec.endReason ? ` The device said: ${rec.endReason.replace(/_/g, ' ')}.` : ''}
          </Fact>
          <Fact term="Device key" testId="recording-fact-key">
            <code className="break-all font-mono text-xs">{rec.keyFingerprint}</code>
            {' '}{rec.keyChanged
              ? <StatusBadge tone="warning" label="Not the key pinned for this device" />
              : <span className="text-muted-foreground">(the key pinned for this device)</span>}
          </Fact>
          <Fact term="Format">Timed JPEG still frames, {rec.fps} per second at most, unchanged frames skipped; not video; no audio.</Fact>
          <Fact term="Recorded under">{MODE_LABEL[rec.mode] ?? rec.mode}. {attendedWords(rec.attended, rec.attribution)}</Fact>
          <Fact term="Started">{formatDate(rec.startedAt)}</Fact>
          <Fact term="Ended">{rec.endedAt ? formatDate(rec.endedAt) : 'Not yet'}</Fact>
          <Fact term="Length">{durationWords(rec)}</Fact>
          <Fact term="Kept until">
            {rec.state === 'EXPIRED' || rec.state === 'DELETED' ? 'Gone' : `${formatDate(rec.expiresAt)} (${rec.retentionDays} days)`}
          </Fact>
          <Fact term="Agent version">{rec.agentVersion ?? 'Not known'}</Fact>
        </dl>
        {rec.segmentList.length > 0 && (
          <ScrollRegion label="Segments of this recording" className="max-h-80 overflow-auto rounded-md border">
            <table className="w-full min-w-[560px] text-xs" data-testid="recording-segment-table">
              <thead className="bg-muted/50 text-left text-muted-foreground">
                <tr>
                  <th scope="col" className="px-2 py-1.5 font-medium">Segment</th>
                  <th scope="col" className="px-2 py-1.5 font-medium">From</th>
                  <th scope="col" className="px-2 py-1.5 font-medium">To</th>
                  <th scope="col" className="px-2 py-1.5 font-medium">Frames</th>
                  <th scope="col" className="px-2 py-1.5 font-medium">Size</th>
                  <th scope="col" className="px-2 py-1.5 font-medium">SHA-256</th>
                  <th scope="col" className="px-2 py-1.5 font-medium">Received</th>
                  <th scope="col" className="px-2 py-1.5 font-medium">Kept</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {rec.segmentList.map((s) => (
                  <tr key={s.seq}>
                    <td className="px-2 py-1.5">{s.seq}</td>
                    <td className="px-2 py-1.5 tabular-nums">{clock(s.startMs)}</td>
                    <td className="px-2 py-1.5 tabular-nums">{clock(s.endMs)}</td>
                    <td className="px-2 py-1.5">{s.frames}</td>
                    <td className="px-2 py-1.5">{sizeWords(s.bytes)}</td>
                    <td className="px-2 py-1.5 font-mono" title={s.sha256}>{s.sha256.slice(0, 16)}…</td>
                    <td className="px-2 py-1.5 whitespace-nowrap">{formatDate(s.receivedAt)}</td>
                    <td className="px-2 py-1.5">{s.stored ? 'Yes' : 'No: removed'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
      </CardContent>
    </Card>
  );
}

export default function RecordingPage() {
  const { id } = useParams<{ id: string }>();
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const { can, isLoading: permsLoading } = usePermissions();
  const allowed = can(CAP.RECORDINGS_VIEW);
  const q = useQuery<RecordingDetail>({
    queryKey: ['session-recording', id],
    enabled: allowed && !!id,
    queryFn: () => sessionRecordingsApi.get(id).then((r) => r.data?.data),
    retry: false,
    refetchOnWindowFocus: false,
  });
  const download = useMutation({
    mutationFn: () => sessionRecordingsApi.playback(id, 'download').then((r) => r.data?.data as { accessId: string }),
    onSuccess: (g) => {
      const a = document.createElement('a');
      a.href = sessionRecordingsApi.downloadUrl(id, g.accessId);
      a.download = `recording-${id}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      toast({ title: 'Download started', description: 'The evidence bundle: every signed statement and segment, to verify away from this server. This download is in the audit log.' });
    },
    onError: (e) => toast({ title: 'Not downloaded', description: apiMessage(e, 'The server did not grant the download.'), variant: 'destructive' }),
  });
  const remove = useMutation({
    mutationFn: (reason: string) => sessionRecordingsApi.remove(id, reason),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['session-recording', id] });
      void qc.invalidateQueries({ queryKey: ['session-recordings'] });
      toast({ title: 'Recording deleted', description: 'Its files are removed. The deletion and your reason are in the audit log.' });
    },
    onError: (e) => toast({ title: 'Not deleted', description: apiMessage(e, 'The recording was not deleted.'), variant: 'destructive' }),
  });
  const askDelete = async () => {
    const why = await confirmAsk({
      title: 'Delete this recording before its retention ends?',
      description: 'Its segments are removed from this server and cannot be played or downloaded again. The record that it existed, and why it was deleted, stay in the audit log.',
      confirmLabel: 'Delete recording',
      destructive: true,
      reason: { label: 'Why is it deleted early?', required: true, minLength: 10, maxLength: 500, hint: 'At least 10 characters. Recorded in the audit log.' },
    });
    if (why !== null) remove.mutate(why);
  };

  if (!allowed) {
    return (
      <div className="p-4 md:p-6">
        {permissionGate(permsLoading, false) === 'checking'
          ? <PermissionChecking />
          : <p className="text-sm text-muted-foreground">You need View session recordings to see this page.</p>}
      </div>
    );
  }
  const rec = q.data;
  return (
    <div className="p-4 md:p-6 space-y-4" data-testid="session-recording-page">
      <PageHeader title="Session recording"
        description={rec ? `${rec.endpointName ?? 'A removed device'}${rec.customerName ? ` · ${rec.customerName}` : ''} · started ${formatDate(rec.startedAt)}` : undefined}
        actions={<Button variant="outline" size="sm" asChild><Link href="/sessions/recordings">All recordings</Link></Button>} />
      {q.isError ? (
        <ErrorState title="This recording could not be loaded." detail={apiMessage(q.error, 'It does not exist, or you cannot see it.')} retry={() => { void q.refetch(); }} retrySafe testId="recording-error" />
      ) : !rec ? (
        <p className="text-sm text-muted-foreground" role="status">Loading…</p>
      ) : (
        <>
          <Card>
            <CardContent className="space-y-3 pt-6 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <RecordingStateBadge {...rec} />
                <span data-testid="recording-state-words">{rec.stateWords}</span>
              </div>
              {rec.endpointName && (
                <p className="text-xs text-muted-foreground">
                  Device: <Link href={`/endpoints/${rec.endpointId}?tab=history`} className="underline-offset-2 hover:underline text-foreground">{rec.endpointName}</Link>
                </p>
              )}
              {(rec.playable || rec.canDelete) && (
                <div className="flex flex-wrap gap-2">
                  {rec.playable && (
                    <Button size="sm" variant="outline" onClick={() => download.mutate()} disabled={download.isPending} data-testid="recording-download">
                      <Download className="mr-1 h-4 w-4" aria-hidden="true" /> Download evidence
                    </Button>
                  )}
                  {rec.canDelete && (
                    <Button size="sm" variant="outline" onClick={() => { void askDelete(); }} disabled={remove.isPending} data-testid="recording-delete">
                      <Trash2 className="mr-1 h-4 w-4" aria-hidden="true" /> Delete…
                    </Button>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
          {rec.playable ? (
            <Card>
              <CardHeader className="pb-3"><CardTitle className="text-sm">Playback</CardTitle></CardHeader>
              <CardContent><Player key={rec.id} rec={rec} /></CardContent>
            </Card>
          ) : (
            <p className="text-sm text-muted-foreground" data-testid="recording-not-playable">
              There is nothing to play: {rec.state === 'EXPIRED' || rec.state === 'DELETED' ? 'its segments are no longer kept.' : 'no segment was kept.'}
            </p>
          )}
          <Facts rec={rec} />
        </>
      )}
    </div>
  );
}

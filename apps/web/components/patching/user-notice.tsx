'use client';

/**
 * 0.253 (§254, pm.user-deferral): notices to the person at the device before
 * a patch policy installs updates or restarts it, and deferral limits.
 *
 * The setting is the portal's own, beside the signed policy: it can only
 * hold a device back from a plan, never widen one, so changing it needs a
 * fresh sign-in but no new approval. The API decides every deferral (the
 * count, the length, the deadline); the device only shows the notice and
 * asks. A notice no tray in a signed-in session showed is "Not notified",
 * never "Notified".
 *
 * - UserNoticeEditor: the fields, for the create form and the policy page.
 * - PolicyUserNoticeCard: the policy page's setting and its notices.
 * - DeviceUserNoticesCard: one device's notices and deferrals (who, when, how many remain).
 */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { patchingApi, type UserNoticeSettings } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { BellRing, Loader2 } from 'lucide-react';

export type UserNoticeDraft = UserNoticeSettings;

/** Off: no notice, no deferral (every policy before 0.253). */
export function defaultUserNotice(): UserNoticeDraft {
  return { install: false, restart: false, maxDeferrals: 2, deferralMinutes: 240, deadlineHours: 48, whenNotNotified: 'proceed' };
}

export const DEFERRAL_LENGTHS: { minutes: number; label: string }[] = [
  { minutes: 15, label: '15 minutes' }, { minutes: 30, label: '30 minutes' }, { minutes: 60, label: '1 hour' }, { minutes: 120, label: '2 hours' },
  { minutes: 240, label: '4 hours' }, { minutes: 480, label: '8 hours' }, { minutes: 1440, label: '1 day' }, { minutes: 2880, label: '2 days' }, { minutes: 4320, label: '3 days' },
];

export const userNoticeOn = (d: UserNoticeDraft) => d.install || d.restart;

export function userNoticeReady(d: UserNoticeDraft): boolean {
  if (!userNoticeOn(d)) return true;
  return Number.isInteger(d.maxDeferrals) && d.maxDeferrals >= 0 && d.maxDeferrals <= 10
    && Number.isInteger(d.deadlineHours) && d.deadlineHours >= 1 && d.deadlineHours <= 336
    && DEFERRAL_LENGTHS.some((x) => x.minutes === d.deferralMinutes);
}

/** The request body's field: the setting, or null for off. */
export const userNoticeBody = (d: UserNoticeDraft): UserNoticeSettings | null => (userNoticeOn(d) ? d : null);

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

export function UserNoticeEditor({ id, value, onChange }: { id: string; value: UserNoticeDraft; onChange: (v: UserNoticeDraft) => void }) {
  const on = userNoticeOn(value);
  return (
    <div className="space-y-2 max-w-xl" data-testid={`${id}-user-notice`}>
      <p className="text-xs font-medium">Notify the person at the device</p>
      <label className="flex items-start gap-2 text-xs">
        <input type="checkbox" className="mt-0.5" checked={value.install} data-testid={`${id}-notice-install`} onChange={(e) => onChange({ ...value, install: e.target.checked })} />
        <span>Before installing updates</span>
      </label>
      <label className="flex items-start gap-2 text-xs">
        <input type="checkbox" className="mt-0.5" checked={value.restart} data-testid={`${id}-notice-restart`} onChange={(e) => onChange({ ...value, restart: e.target.checked })} />
        <span>Before a restart in the restart window</span>
      </label>
      {on && (
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="space-y-1">
            <Label htmlFor={`${id}-max-deferrals`} className="text-xs">Times the person may put it off</Label>
            <Input id={`${id}-max-deferrals`} data-testid={`${id}-max-deferrals`} type="number" min={0} max={10} value={value.maxDeferrals}
              onChange={(e) => onChange({ ...value, maxDeferrals: Number(e.target.value) })} />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-deferral-length`} className="text-xs">Each time, for</Label>
            <select id={`${id}-deferral-length`} data-testid={`${id}-deferral-length`} className={selectClass} value={value.deferralMinutes}
              onChange={(e) => onChange({ ...value, deferralMinutes: Number(e.target.value) })}>
              {DEFERRAL_LENGTHS.map((x) => <option key={x.minutes} value={x.minutes}>{x.label}</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-deadline`} className="text-xs">Deadline, hours after the first notice (1 to 336)</Label>
            <Input id={`${id}-deadline`} data-testid={`${id}-deadline`} type="number" min={1} max={336} value={value.deadlineHours}
              onChange={(e) => onChange({ ...value, deadlineHours: Number(e.target.value) })} />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-not-notified`} className="text-xs">If no one could be notified</Label>
            <select id={`${id}-not-notified`} data-testid={`${id}-not-notified`} className={selectClass} value={value.whenNotNotified}
              onChange={(e) => onChange({ ...value, whenNotNotified: e.target.value as UserNoticeDraft['whenNotNotified'] })}>
              <option value="proceed">Go ahead as planned</option>
              <option value="hold_until_deadline">Wait until the deadline</option>
            </select>
          </div>
        </div>
      )}
      <p className="text-xs text-muted-foreground" data-testid={`${id}-notice-explained`}>
        {on
          ? 'The tray in each signed-in session on the device shows the notice. The person may put it off up to the number of times set here, never past the deadline; the server decides each request, not the device. If no tray shows the notice within 15 minutes (no one signed in, or the tray is not running), the device is recorded as not notified, never as notified. Not a substitute for a maintenance window: a deferred device is left out of that plan and offered the next one. Tested against a simulated tray only; it has not run on a real Windows device.'
          : 'Off: no notice and no deferral; updates and restarts follow the policy\'s windows as before.'}
      </p>
    </div>
  );
}

// ── The policy page ──────────────────────────────────────────────────────────

export interface NoticeRow {
  id: string; kind: 'install' | 'restart'; endpointId: string; policy: { id: string; name: string };
  issuedAt: string; deadlineAt: string; deferrals: number; maxDeferrals: number | null; deferralsLeft: number; deferredUntil: string | null;
  shownAt: string | null; shownUser: string | null; continuedAt: string | null; continuedUser: string | null;
  notNotifiedAt: string | null; notNotifiedReason: string | null; resolvedAt: string | null; resolution: string | null;
  state: 'waiting' | 'deferred' | 'not_notified' | 'resolved';
  history: { number: number; by: string; at: string; until: string }[];
  /** 0.301 (pm.user-deferral-closed-notice-limit): where maxDeferrals comes from. An open notice reads the setting now. */
  limitFrom?: 'issued' | 'current_setting';
  issuedRule?: { maxDeferrals: number; deadlineHours: number; whenNotNotified: string } | null;
}

const RESOLUTION_WORDS: Record<string, string> = {
  continued: 'The person chose to go ahead',
  no_answer: 'Shown; not answered',
  not_notified: 'Not notified; went ahead',
  deadline: 'Went ahead at the deadline',
  notices_off: 'Notices turned off',
};

export function noticeBadge(n: Pick<NoticeRow, 'state' | 'resolution'>): { tone: Tone; label: string } {
  if (n.state === 'deferred') return { tone: 'pending', label: 'Deferred' };
  if (n.state === 'waiting') return { tone: 'info', label: 'Waiting for the person' };
  if (n.state === 'not_notified') return { tone: 'warning', label: 'Not notified' };
  if (n.resolution === 'deadline') return { tone: 'warning', label: 'Forced at deadline' };
  if (n.resolution === 'not_notified') return { tone: 'warning', label: 'Not notified' };
  return { tone: 'neutral', label: 'Closed' };
}

function NoticeList({ rows, showDevice, deviceName }: { rows: NoticeRow[]; showDevice?: boolean; deviceName?: (id: string) => string }) {
  if (!rows.length) return <p className="text-xs text-muted-foreground" data-testid="user-notices-empty">No notices yet.</p>;
  return (
    <ul className="space-y-2 text-xs" data-testid="user-notices">
      {rows.map((n) => {
        const b = noticeBadge(n);
        return (
          <li key={n.id} className="rounded-md border p-2" data-testid="user-notice-row">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={b.tone} label={b.label} />
              <span className="font-medium">{n.kind === 'install' ? 'Install' : 'Restart'}</span>
              {showDevice && <span>{deviceName?.(n.endpointId) ?? n.endpointId}</span>}
              {!showDevice && <span className="text-muted-foreground">{n.policy.name}</span>}
              <span className="text-muted-foreground">Issued {formatDate(n.issuedAt)}; deadline {formatDate(n.deadlineAt)}</span>
            </div>
            <p className="mt-1">
              Deferred {n.deferrals} of {n.maxDeferrals ?? 0}; {n.resolvedAt ? 'none remain (closed)' : `${n.deferralsLeft} remain`}.
              {n.deferredUntil && n.state === 'deferred' ? ` Deferred until ${formatDate(n.deferredUntil)}.` : ''}
              {n.resolvedAt && n.resolution ? ` ${RESOLUTION_WORDS[n.resolution] ?? n.resolution}, ${formatDate(n.resolvedAt)}.` : ''}
              {n.resolvedAt ? (n.limitFrom === 'issued' ? ' The limit is the one it was issued under.' : ' Issued before 0.301, so the limit shown is the policy\'s setting now.') : ''}
            </p>
            {n.notNotifiedReason && <p className="mt-1 text-status-warning">{n.notNotifiedReason}</p>}
            {n.history.length > 0 && (
              <ul className="mt-1 list-disc pl-4 text-muted-foreground" data-testid="user-notice-history">
                {n.history.map((h) => <li key={h.number}>Deferral {h.number} by {h.by}, {formatDate(h.at)}, until {formatDate(h.until)}</li>)}
              </ul>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

export function PolicyUserNoticeCard({ policyId, setting, words, from, mayChange, notices, hostnames }: {
  policyId: string; setting: UserNoticeSettings | null; words: string; from: 'policy' | 'series'; mayChange: boolean; notices: NoticeRow[]; hostnames: Map<string, string>;
}) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<UserNoticeDraft>(setting ?? defaultUserNotice());
  const save = useMutation({
    mutationFn: () => patchingApi.setUserNotice(policyId, userNoticeBody(draft)),
    onSuccess: () => { setEditing(false); qc.invalidateQueries({ queryKey: ['patch-policy', policyId] }); toast({ title: 'Notice setting saved' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'The setting could not be saved.'), variant: 'destructive' }),
  });
  const onSave = async () => {
    const next = userNoticeBody(draft);
    const ok = await confirmAsk({
      title: next ? 'Notify and allow deferral?' : 'Turn notices off?',
      description: next
        ? `The person at each device of this policy may put off ${[next.install ? 'installs' : null, next.restart ? 'restarts' : null].filter(Boolean).join(' and ')} up to ${next.maxDeferrals} time(s), never past ${next.deadlineHours} hours after the first notice. A deferred device is left out of that plan. ${from === 'series' ? 'This applies to every revision of the company-wide or assignable policy.' : ''}`
        : 'No more notices; an open notice is closed and its device goes ahead with the next plan.',
      confirmLabel: 'Save',
    });
    if (ok) save.mutate();
  };
  return (
    <Card className="mb-4" data-testid="policy-user-notice">
      <CardHeader className="pb-3 flex flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><BellRing className="h-4 w-4" />Notices to the person at the device</CardTitle>
        {mayChange && !editing && <Button size="sm" variant="outline" data-testid="policy-user-notice-edit" onClick={() => { setDraft(setting ?? defaultUserNotice()); setEditing(true); }}>Change</Button>}
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p data-testid="policy-user-notice-words">{words}</p>
        {from === 'series' && <p className="text-xs text-muted-foreground">Set on the company-wide or assignable policy; every revision uses it.</p>}
        {editing && (
          <div className="space-y-2">
            <UserNoticeEditor id="pun" value={draft} onChange={setDraft} />
            <div className="flex gap-2">
              <Button size="sm" disabled={!userNoticeReady(draft) || save.isPending} data-testid="policy-user-notice-save" onClick={onSave}>
                {save.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}Save
              </Button>
              <Button size="sm" variant="outline" onClick={() => setEditing(false)}>Cancel</Button>
            </div>
          </div>
        )}
        <NoticeList rows={notices} showDevice deviceName={(id) => hostnames.get(id) ?? id} />
      </CardContent>
    </Card>
  );
}

// ── The device page ─────────────────────────────────────────────────────────

export function DeviceUserNoticesCard({ endpointId }: { endpointId: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['endpoint-patch-notices', endpointId],
    queryFn: () => patchingApi.endpointNotices(endpointId).then((r) => r.data.data as NoticeRow[]),
  });
  // Nothing drawn for a device no policy has ever notified about.
  if (isLoading || (!isError && !data?.length)) return null;
  return (
    <Card className="mb-4" data-testid="device-user-notices">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm flex items-center gap-2"><BellRing className="h-4 w-4" />Notices and deferrals</CardTitle>
      </CardHeader>
      <CardContent className="text-sm">
        {isError ? <p className="text-xs text-status-critical">The notices could not be loaded.</p> : <NoticeList rows={data ?? []} />}
      </CardContent>
    </Card>
  );
}

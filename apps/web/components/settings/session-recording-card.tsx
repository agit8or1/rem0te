'use client';

import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { businessesApi, sessionRecordingSettingsApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useToast } from '@/hooks/use-toast';
import { MODE_LABEL, type RecordingMode, type RecordingSettings, type RecordingSettingValue } from '@/lib/session-recordings';

/**
 * Settings → General → Session recording (0.262, §265). Whether remote
 * sessions on a customer's devices are recorded, for how long recordings are
 * kept and at how many frames a second: the customer's own setting (its
 * Business Owner or the MSP changes it) or the MSP's default (a Platform
 * Admin's). Off by default.
 *
 * The card is drawn even when this server cannot keep recordings (no
 * SESSION_RECORDING_DIR / SESSION_RECORDING_KEY): the controls stay, with the
 * server's reason, and turning recording on is refused by the server
 * (409 RECORDING_STORAGE_UNAVAILABLE), shown here in its words.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

function apiError(e: unknown) {
  const m = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  return typeof m === 'string' ? m : Array.isArray(m) ? m.join('; ') : 'The setting was not saved.';
}

function describe(v: RecordingSettingValue) {
  if (v.mode === 'off') return 'Sessions are not recorded.';
  const what = v.mode === 'all' ? 'Every session is recorded' : 'Unattended sessions are recorded';
  return `${what}, ${v.fps} frame${v.fps === 1 ? '' : 's'} a second, kept for ${v.retentionDays} days.`;
}

/** Mode, retention and frames a second, as labelled fields. */
function SettingFields({ idPrefix, value, onChange, bounds, disabled }: {
  idPrefix: string;
  value: RecordingSettingValue;
  onChange: (v: RecordingSettingValue) => void;
  bounds: RecordingSettings['bounds'];
  disabled?: boolean;
}) {
  const modes: RecordingMode[] = ['off', 'all', 'unattended'];
  const fpsChoices: number[] = [];
  for (let n = bounds.fps.min; n <= bounds.fps.max; n++) fpsChoices.push(n);
  return (
    <div className="space-y-3">
      <fieldset className="space-y-2" disabled={disabled}>
        <legend className="text-sm font-medium">Record</legend>
        {modes.map((m) => (
          <div key={m} className="flex items-start gap-2">
            <input type="radio" id={`${idPrefix}-mode-${m}`} name={`${idPrefix}-mode`} value={m} checked={value.mode === m}
              onChange={() => onChange({ ...value, mode: m })} className="mt-0.5 h-5 w-5 shrink-0" />
            <Label htmlFor={`${idPrefix}-mode-${m}`} className="font-normal leading-snug">
              {MODE_LABEL[m]}
              {m === 'unattended' && <span className="block text-xs text-muted-foreground">Every session except one started from a support request the person at the device opened.</span>}
            </Label>
          </div>
        ))}
      </fieldset>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor={`${idPrefix}-retention`}>Keep recordings for (days)</Label>
          <Input id={`${idPrefix}-retention`} type="number" inputMode="numeric" min={bounds.retentionDays.min} max={bounds.retentionDays.max} required disabled={disabled}
            value={Number.isFinite(value.retentionDays) ? String(value.retentionDays) : ''}
            onChange={(e) => onChange({ ...value, retentionDays: e.target.value === '' ? NaN : Number(e.target.value) })}
            aria-describedby={`${idPrefix}-retention-hint`} />
          <p id={`${idPrefix}-retention-hint`} className="text-xs text-muted-foreground">
            {bounds.retentionDays.min} to {bounds.retentionDays.max}; {bounds.retentionDays.default} by default. A recording is deleted when its retention ends, and that is audited.
          </p>
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${idPrefix}-fps`}>Frames a second</Label>
          <select id={`${idPrefix}-fps`} className={selectClass} disabled={disabled} value={String(value.fps)} onChange={(e) => onChange({ ...value, fps: Number(e.target.value) })}>
            {fpsChoices.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
          <p className="text-xs text-muted-foreground">More frames make larger recordings. Unchanged frames are skipped.</p>
        </div>
      </div>
    </div>
  );
}

function validValue(v: RecordingSettingValue, b: RecordingSettings['bounds']) {
  return Number.isInteger(v.retentionDays) && v.retentionDays >= b.retentionDays.min && v.retentionDays <= b.retentionDays.max
    && Number.isInteger(v.fps) && v.fps >= b.fps.min && v.fps <= b.fps.max;
}

/** The customer's own setting, or the MSP's default. Mounted with a key, so it starts from what the server said. */
function CustomerForm({ data, onSaved }: { data: RecordingSettings; onSaved: (d: RecordingSettings) => void }) {
  const { toast } = useToast();
  const biz = data.business!;
  const [own, setOwn] = useState(biz.setting !== null);
  const [value, setValue] = useState<RecordingSettingValue>(() => ({
    mode: (biz.setting?.mode ?? biz.effective.mode) as RecordingMode,
    retentionDays: biz.setting?.retentionDays ?? data.bounds.retentionDays.default,
    fps: biz.setting?.fps ?? biz.effective.fps,
  }));
  const [error, setError] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: () => sessionRecordingSettingsApi.setBusiness(biz.id, own ? value : null).then((r) => r.data?.data as RecordingSettings),
    onSuccess: (d) => { setError(null); onSaved(d); toast({ title: 'Saved', description: 'The change is in the audit log.' }); },
    onError: (e) => { setError(apiError(e)); toast({ title: 'Not saved', description: apiError(e), variant: 'destructive' }); },
  });
  const ok = !own || validValue(value, data.bounds);
  return (
    <form className="space-y-3" data-testid="session-recording-customer-form" aria-label={`Session recording for ${biz.name}`}
      onSubmit={(e: FormEvent) => { e.preventDefault(); if (ok) save.mutate(); }}>
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">Setting for {biz.name}</legend>
        <div className="flex items-start gap-2">
          <input type="radio" id="srec-use-default" name="srec-source" checked={!own} onChange={() => setOwn(false)} className="mt-0.5 h-5 w-5 shrink-0" />
          <Label htmlFor="srec-use-default" className="font-normal">Use the MSP default <span className="text-muted-foreground">({describe(data.default).replace(/\.$/, '')})</span></Label>
        </div>
        <div className="flex items-start gap-2">
          <input type="radio" id="srec-use-own" name="srec-source" checked={own} onChange={() => setOwn(true)} className="mt-0.5 h-5 w-5 shrink-0" />
          <Label htmlFor="srec-use-own" className="font-normal">Set for this customer</Label>
        </div>
      </fieldset>
      {own && <SettingFields idPrefix="srec-customer" value={value} onChange={setValue} bounds={data.bounds} />}
      {error && <p role="alert" className="text-sm text-status-critical" data-testid="session-recording-error">{error}</p>}
      <Button type="submit" size="sm" disabled={save.isPending || !ok}>{save.isPending ? 'Saving…' : 'Save'}</Button>
    </form>
  );
}

function DefaultForm({ data, onSaved }: { data: RecordingSettings; onSaved: () => void }) {
  const { toast } = useToast();
  const [value, setValue] = useState<RecordingSettingValue>(() => ({ ...data.default }));
  const [error, setError] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: () => sessionRecordingSettingsApi.setDefault(value),
    onSuccess: () => { setError(null); onSaved(); toast({ title: 'Saved', description: 'The change is in the audit log.' }); },
    onError: (e) => { setError(apiError(e)); toast({ title: 'Not saved', description: apiError(e), variant: 'destructive' }); },
  });
  const ok = validValue(value, data.bounds);
  return (
    <form className="space-y-3" data-testid="session-recording-default-form" aria-label="The MSP default for session recording"
      onSubmit={(e: FormEvent) => { e.preventDefault(); if (ok) save.mutate(); }}>
      <SettingFields idPrefix="srec-default" value={value} onChange={setValue} bounds={data.bounds} />
      {error && <p role="alert" className="text-sm text-status-critical" data-testid="session-recording-default-error">{error}</p>}
      <Button type="submit" size="sm" variant="outline" disabled={save.isPending || !ok}>{save.isPending ? 'Saving…' : 'Save the default'}</Button>
    </form>
  );
}

export function SessionRecordingCard() {
  const qc = useQueryClient();
  const { isPlatformAdmin } = usePermissions();
  const [picked, setPicked] = useState('');
  const { data: businesses = [] } = useQuery({
    // The shell's customer selector reads the same list under this key (header-menus.tsx): one request per page.
    queryKey: ['businesses', 'context-list'],
    enabled: isPlatformAdmin,
    staleTime: 5 * 60_000,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const key = ['session-recording-settings', picked];
  const { data, isLoading, isError } = useQuery<RecordingSettings>({
    queryKey: key,
    queryFn: () => sessionRecordingSettingsApi.get(picked || undefined).then((r) => r.data?.data),
    retry: false,
  });
  const saved = (d: RecordingSettings) => qc.setQueryData(key, d);
  // The default's answer names no customer: read the picked one again rather than drop it.
  const savedDefault = () => qc.invalidateQueries({ queryKey: ['session-recording-settings'] });
  if (isError) return null;
  return (
    <Card data-testid="session-recording-card">
      <CardHeader><CardTitle className="text-sm">Session recording</CardTitle></CardHeader>
      <CardContent className="space-y-4 text-sm">
        <div className="space-y-2 text-muted-foreground">
          <p>
            The signed Windows agent can record remote sessions on the device. A recording is timed JPEG still frames (1–5 a
            second), not video; no audio. Off by default.
          </p>
          <p>
            The person at the device sees a notice, “This session is being recorded”, for the whole recording. If the notice
            cannot be shown, nothing is recorded.
          </p>
          <p>
            Turning recording off, or removing a customer, deletes nothing already recorded: each recording is kept until its
            own retention ends. Watching or downloading one needs View session recordings, and each time is in the audit log.
          </p>
        </div>
        {isLoading || !data ? <p className="text-muted-foreground">Loading…</p> : (
          <>
            {!data.storage.available && (
              <div className="rounded-md border border-status-warning-base/30 bg-status-warning-soft p-3" data-testid="session-recording-storage">
                <StatusBadge tone="warning" label="Storage not configured" />
                <p className="mt-1 text-foreground">{data.storage.reason ?? 'This server cannot keep recordings.'} Recording cannot be turned on until it is set.</p>
              </div>
            )}
            {data.storage.keys && (data.storage.keys.previousKeys > 0 || data.storage.keys.unreadableSegments > 0) && (
              <div className="rounded-md border p-3" data-testid="session-recording-key-rotation">
                <StatusBadge
                  tone={data.storage.keys.unreadableSegments > 0 ? 'warning' : data.storage.keys.pendingSegments > 0 ? 'info' : 'success'}
                  label={data.storage.keys.unreadableSegments > 0 ? 'Some segments unreadable' : data.storage.keys.pendingSegments > 0 ? 'Re-encrypting' : 'Re-encrypted'}
                />
                <p className="mt-1 text-foreground">
                  {data.storage.keys.pendingSegments > 0
                    ? `${data.storage.keys.pendingSegments} stored segment${data.storage.keys.pendingSegments === 1 ? ' is' : 's are'} still under a previous key; the sweep re-encrypts them every ten minutes. Keep SESSION_RECORDING_KEY_PREVIOUS until this says none.`
                    : data.storage.keys.previousKeys > 0
                      ? 'Every readable segment is under the current key. SESSION_RECORDING_KEY_PREVIOUS can be removed from api.env.'
                      : 'No previous key is configured.'}
                  {data.storage.keys.unreadableSegments > 0 && ` ${data.storage.keys.unreadableSegments} segment${data.storage.keys.unreadableSegments === 1 ? '' : 's'} could not be opened with any configured key; they are kept as they are.`}
                </p>
              </div>
            )}
            {isPlatformAdmin && (
              <div className="max-w-sm space-y-1">
                <Label htmlFor="srec-customer">Customer</Label>
                <select id="srec-customer" className={selectClass} value={picked} onChange={(e) => setPicked(e.target.value)}>
                  <option value="">Choose a customer…</option>
                  {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                </select>
              </div>
            )}
            {data.business && (
              <div className="space-y-2 rounded-md border p-3" data-testid="session-recording-business" data-mode={data.business.effective.mode}>
                <p className="font-medium">{data.business.name}</p>
                <p className="text-xs text-muted-foreground">
                  {describe(data.business.effective)} {data.business.setting === null ? '(The MSP default.)' : '(Set for this customer.)'}
                </p>
                {data.business.canChange
                  ? <CustomerForm key={`${data.business.id}:${JSON.stringify(data.business.setting)}`} data={data} onSaved={saved} />
                  : <p className="text-xs text-muted-foreground">A Business Owner or the MSP changes this.</p>}
              </div>
            )}
            <div className="space-y-2 rounded-md border p-3" data-testid="session-recording-default" data-mode={data.default.mode}>
              <p className="font-medium">MSP default</p>
              <p className="text-xs text-muted-foreground">Customers without their own setting: {describe(data.default).toLowerCase()}</p>
              {data.canChangeDefault && <DefaultForm key={JSON.stringify(data.default)} data={data} onSaved={savedDefault} />}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

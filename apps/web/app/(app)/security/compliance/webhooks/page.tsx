'use client';

/**
 * Security webhooks (0.132, sec.webhooks, §124; docs/security-webhooks.md):
 * signed security events sent to a PSA or another tool the business runs.
 *
 * Every route needs security:configure and reach over the whole business;
 * the server checks both. Creating or changing one may ask to confirm it is
 * you (security.webhook); switching one off, deleting one and Send test
 * never do. The page never shows a URL or a secret after saving: the server
 * returns the host only. Deleting asks here with useConfirm.
 *
 * 0.134 (sec.webhooks-replay): a delivery that failed or expired has a
 * Resend button when the server says it may be resent (`resendable`). It asks
 * here with useConfirm, never for a fresh sign-in, and the row then lists who
 * resent it and when.
 */
import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, securityWebhooksApi } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { useAsks, confirmSentence } from '@/lib/confirm-policy';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { Definition, Empty, PermissionChecking, Refused, Table, apiMessage } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { cn } from '@/lib/utils';
import type { Child } from '@/lib/security-compliance';
import {
  EVENT_SHORT, LABEL_MAX, STATE_LABEL, STATE_TONE, healthOf, resendText, resultText, secretOk,
  type DeliveryRow, type WebhookEvent, type WebhookList, type WebhookView,
} from '@/lib/security-webhooks';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;
const when = (s: string | null) => (s ? new Date(s).toLocaleString() : '—');

/** A random signing secret, made in this browser: 32 bytes as hex. Copy it to the receiver before saving. */
function newSecret(): string {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export default function SecurityWebhooksPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.SECURITY_CONFIGURE);
  const gate = permissionGate(permsLoading, allowed);
  const [customerId, setCustomerId] = React.useState('');
  const [adding, setAdding] = React.useState(false);
  const params: Record<string, string> = customerId ? { customerId } : {};
  const list = useQuery({
    queryKey: ['security-webhooks', params],
    queryFn: () => securityWebhooksApi.list(params).then((r) => r.data?.data as WebhookList),
    enabled: allowed,
    retry,
  });
  const customers = useQuery({
    queryKey: ['security-compliance', 'customers'],
    queryFn: () => api.get('/security/compliance/customers').then((r) => r.data?.data?.customers as Child[]),
    enabled: allowed && isPlatformAdmin,
    retry,
  });
  const d = list.data;
  const live = d?.webhooks.filter((w) => !w.deleted) ?? [];
  const mayAdd = !!d && (!isPlatformAdmin || !!customerId) && live.length < d.limits.perBusiness;

  return (
    <div className="p-6 space-y-6" data-testid="security-webhooks-page">
      <PageHeader
        title="Security webhooks"
        description="Send signed security events (a control that starts failing, an exception granted, expiring or ended, a policy that drifts, a score that changes band, a remediation request that closes) to your PSA or another tool."
        actions={allowed && !adding ? <Button size="sm" className="h-9" disabled={!mayAdd} onClick={() => setAdding(true)} data-testid="security-webhook-add">Add webhook</Button> : undefined}
      />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
        <Refused error={{ response: { status: 403, data: { message: 'Security webhooks need the Configure security permission.' } } }} />
      ) : (
        <>
          {isPlatformAdmin && (
            <label className="flex flex-col gap-1 text-xs text-muted-foreground w-fit">
              Customer
              <select className={cn(selectClass, 'w-[220px]')} value={customerId} onChange={(e) => { setCustomerId(e.target.value); setAdding(false); }} data-testid="security-webhooks-customer">
                <option value="">All customers</option>
                {(customers.data ?? []).filter((c) => c.ref).map((c) => <option key={c.ref!.id} value={c.ref!.id}>{c.ref!.name}</option>)}
              </select>
              {!customerId && <span>Choose a customer to add a webhook.</span>}
            </label>
          )}
          <Definition>
            <p>Each event is a small JSON document carrying ids, listed values and times only: never a device name, a person, evidence, a reason or a policy&apos;s name. Every request is signed with HMAC-SHA256 over the timestamp and the body using the secret you set here, and carries an event id the receiver uses to ignore a repeat. The documentation shows how to check it.</p>
            <p>Events are sent from a queue, a few seconds after they happen. A receiver that fails is tried again after 1, 5 and 15 minutes, 1 hour and 4 hours, then the event is marked failed; an event waiting more than 72 hours expires. A failed or expired event can be resent up to {d?.limits.maxResends ?? 3} times from its webhook&apos;s deliveries, with the same event id and body. An integration or notifications containment pause holds everything until it is lifted. Switching a webhook off or deleting it never deletes its history or the audit log.</p>
          </Definition>
          {adding && d && (
            <WebhookForm events={d.events} customerId={customerId || null} onDone={() => setAdding(false)} />
          )}
          {list.error ? <Refused error={list.error} /> : null}
          {list.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && (live.length === 0 ? (
            <Empty>No security webhook{customerId || !isPlatformAdmin ? ' for this customer' : ''} yet. Nothing is sent until you add one.</Empty>
          ) : (
            <div className="space-y-4">
              {live.map((w) => <WebhookCard key={w.id} w={w} events={d.events} showCustomer={isPlatformAdmin && !customerId} />)}
              <p className="text-xs text-muted-foreground">{live.length} of {d.limits.perBusiness} webhooks{customerId || !isPlatformAdmin ? ' for this customer' : ''}.</p>
            </div>
          ))}
        </>
      )}
    </div>
  );
}

/** A new webhook, or a change to one. A new URL needs a new secret. */
function WebhookForm({ events, customerId, existing, onDone }: {
  events: WebhookList['events']; customerId: string | null; existing?: WebhookView; onDone: () => void;
}) {
  const asks = useAsks('security.webhook');
  const qc = useQueryClient();
  const { toast } = useToast();
  const [url, setUrl] = React.useState('');
  const [secret, setSecret] = React.useState('');
  const [label, setLabel] = React.useState(existing?.label ?? '');
  const [chosen, setChosen] = React.useState<WebhookEvent[]>(existing?.events ?? events.map((e) => e.id));
  const m = useMutation({
    mutationFn: (): Promise<unknown> => {
      if (!existing) return securityWebhooksApi.create({ ...(customerId ? { customerId } : {}), url: url.trim(), secret, events: chosen, ...(label.trim() ? { label: label.trim() } : {}) });
      return securityWebhooksApi.update(existing.id, {
        ...(url.trim() ? { url: url.trim(), secret } : secret ? { secret } : {}),
        events: chosen, label: label.trim() || null,
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['security-webhooks'] });
      toast({ title: existing ? 'Webhook changed' : 'Webhook added', description: 'Recorded in the audit log by its host. The URL and secret are not shown again.' });
      onDone();
    },
  });
  const urlNeeded = !existing;
  const secretNeeded = !existing || !!url.trim();
  const valid = chosen.length > 0 && (!urlNeeded || url.trim().length > 0) && (secretNeeded ? secretOk(secret) : (!secret || secretOk(secret))) && label.length <= LABEL_MAX;
  const id = existing?.id ?? 'new';
  return (
    <Card data-testid="security-webhook-form">
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{existing ? `Change ${existing.label ?? existing.host}` : 'Add a security webhook'}</CardTitle>
        <p className="text-xs text-muted-foreground">
          The address must be a public HTTPS name. The URL and the secret are kept sealed and never shown again; only the host is shown and recorded. {confirmSentence(asks)}
        </p>
      </CardHeader>
      <CardContent>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); if (valid && !m.isPending) m.mutate(); }}>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor={`wh-url-${id}`} className="text-xs">{existing ? `New URL (now ${existing.host}; leave empty to keep it)` : 'URL (https://…)'}</Label>
              <Input id={`wh-url-${id}`} type="url" inputMode="url" autoComplete="off" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://psa.example.com/hooks/rem0te" data-testid="security-webhook-url" />
            </div>
            <div className="space-y-1">
              <Label htmlFor={`wh-label-${id}`} className="text-xs">Label (optional, up to {LABEL_MAX} characters)</Label>
              <Input id={`wh-label-${id}`} maxLength={LABEL_MAX} value={label} onChange={(e) => setLabel(e.target.value)} data-testid="security-webhook-label" />
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor={`wh-secret-${id}`} className="text-xs">
              {existing ? (url.trim() ? 'Signing secret (a new URL needs a new one)' : 'New signing secret (leave empty to keep it)') : 'Signing secret (16–256 characters, no spaces)'}
            </Label>
            <div className="flex flex-wrap gap-2">
              <Input id={`wh-secret-${id}`} autoComplete="off" spellCheck={false} className="font-mono flex-1 min-w-[240px]" value={secret} onChange={(e) => setSecret(e.target.value)} data-testid="security-webhook-secret" />
              <Button type="button" variant="outline" size="sm" className="h-9" onClick={() => setSecret(newSecret())} data-testid="security-webhook-generate">Generate</Button>
            </div>
            <p className="text-xs text-muted-foreground">Give the receiver the same secret before you save: this page never shows it again.</p>
          </div>
          <fieldset className="space-y-2">
            <legend className="text-xs font-medium">Events</legend>
            {events.map((e) => (
              <label key={e.id} className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={chosen.includes(e.id)} data-testid={`security-webhook-event-${e.id}`}
                  onChange={(x) => setChosen((c) => (x.target.checked ? events.map((v) => v.id).filter((v) => v === e.id || c.includes(v)) : c.filter((v) => v !== e.id)))} />
                <span><span className="font-medium">{EVENT_SHORT[e.id]}</span> <code className="text-xs">{e.id}</code><span className="block text-xs text-muted-foreground">{e.label}</span></span>
              </label>
            ))}
          </fieldset>
          {m.isError && <p className="text-sm text-destructive" role="alert" data-testid="security-webhook-error">{apiMessage(m.error, 'The webhook was refused.')}</p>}
          <div className="flex gap-2">
            <Button type="submit" disabled={!valid || m.isPending} data-testid="security-webhook-save">{m.isPending ? 'Saving…' : existing ? 'Save changes' : 'Add webhook'}</Button>
            <Button type="button" variant="outline" onClick={onDone}>Cancel</Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function WebhookCard({ w, events, showCustomer }: { w: WebhookView; events: WebhookList['events']; showCustomer: boolean }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const [editing, setEditing] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const done = () => qc.invalidateQueries({ queryKey: ['security-webhooks'] });
  const fail = (title: string) => (e: unknown) => toast({ title, description: apiMessage(e, 'The request was refused.'), variant: 'destructive' });
  const test = useMutation({
    mutationFn: () => securityWebhooksApi.test(w.id).then((r) => r.data?.data as { ok: boolean; result: string }),
    onSuccess: (r) => { done(); toast({ title: r.ok ? 'Test delivered' : 'Test not accepted', description: `${resultText(r.result)}. Recorded in the audit log.`, ...(r.ok ? {} : { variant: 'destructive' as const }) }); },
    onError: fail('Test not sent'),
  });
  const toggle = useMutation({
    mutationFn: (enabled: boolean) => securityWebhooksApi.update(w.id, { enabled }),
    onSuccess: (_r, enabled) => { done(); toast({ title: enabled ? 'Webhook switched on' : 'Webhook switched off', description: enabled ? 'Events from now on are sent.' : 'Events waiting were cancelled; nothing is sent until it is switched on again.' }); },
    onError: fail('Not changed'),
  });
  const resend = useMutation({
    mutationFn: (deliveryId: string) => securityWebhooksApi.resend(w.id, deliveryId).then((r) => r.data?.data as { series: number; held: boolean }),
    onSuccess: (r) => {
      done();
      qc.invalidateQueries({ queryKey: ['security-webhooks', 'deliveries', w.id] });
      toast({ title: 'Event queued again', description: `${r.held ? 'A containment pause holds it until it is lifted. ' : 'It is sent within a few seconds, with the same event id and body. '}Recorded in the audit log.` });
    },
    onError: fail('Not resent'),
  });
  const remove = useMutation({
    mutationFn: () => securityWebhooksApi.remove(w.id),
    onSuccess: () => { done(); toast({ title: 'Webhook deleted', description: 'Its delivery log and the audit log are kept.' }); },
    onError: fail('Not deleted'),
  });
  const deliveries = useQuery({
    queryKey: ['security-webhooks', 'deliveries', w.id],
    queryFn: () => securityWebhooksApi.deliveries(w.id).then((r) => r.data?.data?.deliveries as DeliveryRow[]),
    enabled: open,
    retry,
  });
  const h = healthOf(w);
  const name = w.label ?? w.host;

  async function del() {
    const ok = await confirmAsk({
      title: `Delete the webhook to ${w.host}?`,
      description: 'Nothing more is sent to it and events waiting are cancelled. Its URL and secret are erased; its delivery log and the audit log are kept.',
      confirmLabel: 'Delete', destructive: true,
    });
    if (ok) remove.mutate();
  }

  async function again(x: DeliveryRow) {
    const ok = await confirmAsk({
      title: `Resend ${EVENT_SHORT[x.type].toLowerCase()} (sequence ${x.sequence}) to ${w.host}?`,
      description: 'The same event, with the same event id and body, is queued again and tried as a new series. A receiver that already handled it can ignore it by its id.',
      confirmLabel: 'Resend',
    });
    if (ok) resend.mutate(x.id);
  }

  if (editing) return <WebhookForm events={events} customerId={null} existing={w} onDone={() => setEditing(false)} />;
  return (
    <Card data-testid="security-webhook-row" data-id={w.id} data-enabled={w.enabled}>
      <CardHeader className="pb-2">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="text-base">{name}</CardTitle>
            <p className="text-xs text-muted-foreground">{w.host}{showCustomer ? ` · ${w.customerName}` : ''} · signed with HMAC-SHA256</p>
          </div>
          <StatusBadge tone={h.tone} label={h.label} />
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-2">
          <div><dt className="inline text-muted-foreground">Events: </dt><dd className="inline">{w.events.map((e) => EVENT_SHORT[e]).join(', ')}</dd></div>
          <div><dt className="inline text-muted-foreground">Last result: </dt><dd className="inline">{resultText(w.health.lastResult)}</dd></div>
          <div><dt className="inline text-muted-foreground">Last delivered: </dt><dd className="inline">{when(w.health.lastSuccessAt)}</dd></div>
          <div><dt className="inline text-muted-foreground">Queue: </dt><dd className="inline">{w.queue.pending} waiting, {w.queue.delivered} delivered, {w.queue.failed} failed, {w.queue.expired} expired</dd></div>
          {w.health.failuresInRow > 0 && <div><dt className="inline text-muted-foreground">Failures in a row: </dt><dd className="inline">{w.health.failuresInRow}</dd></div>}
          {w.health.dropped > 0 && <div><dt className="inline text-muted-foreground">Not queued (the queue was full): </dt><dd className="inline">{w.health.dropped}</dd></div>}
        </dl>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" className="h-8" disabled={!w.enabled || test.isPending} onClick={() => test.mutate()} data-testid="security-webhook-test">{test.isPending ? 'Sending…' : 'Send test'}</Button>
          <Button size="sm" variant="outline" className="h-8" disabled={toggle.isPending} onClick={() => toggle.mutate(!w.enabled)} data-testid="security-webhook-toggle">{w.enabled ? 'Switch off' : 'Switch on'}</Button>
          <Button size="sm" variant="outline" className="h-8" onClick={() => setEditing(true)} data-testid="security-webhook-edit">Change…</Button>
          <Button size="sm" variant="outline" className="h-8" onClick={() => setOpen((o) => !o)} aria-expanded={open} data-testid="security-webhook-deliveries">{open ? 'Hide deliveries' : 'Deliveries'}</Button>
          <Button size="sm" variant="outline" className="h-8 text-destructive" disabled={remove.isPending} onClick={del} data-testid="security-webhook-delete">Delete…</Button>
        </div>
        {!w.enabled && <p className="text-xs text-muted-foreground">Switched off: Send test is available once it is on again.</p>}
        {open && (deliveries.error ? <Refused error={deliveries.error} /> : deliveries.isLoading ? <p className="text-sm text-muted-foreground">Loading…</p> : (
          <Table
            head={['Event', 'Sequence', 'State', 'Tries', 'Result', 'Queued', 'Delivered', 'Resend']}
            empty="Nothing has been queued for this webhook yet."
            rows={(deliveries.data ?? []).map((x) => [
              <span key="e" className="block text-left">{EVENT_SHORT[x.type]}</span>,
              <span key="n">{x.sequence}</span>,
              <StatusBadge key="s" tone={STATE_TONE[x.state]} label={STATE_LABEL[x.state]} />,
              <span key="a">{x.attempts}</span>,
              <span key="r" className="block text-left text-xs" data-testid="security-webhook-delivery-result">
                {resultText(x.lastResult)}
                {x.resends.map((r) => <span key={r.series} className="block text-muted-foreground" data-testid="security-webhook-resend-record">{resendText(r)}</span>)}
              </span>,
              <span key="q" className="whitespace-nowrap text-xs">{when(x.createdAt)}</span>,
              <span key="d" className="whitespace-nowrap text-xs">{when(x.deliveredAt)}</span>,
              x.resendable
                ? <Button key="x" size="sm" variant="outline" className="h-7" disabled={resend.isPending} onClick={() => again(x)} data-testid="security-webhook-resend" aria-label={`Resend sequence ${x.sequence}`}>Resend…</Button>
                : <span key="x" className="text-xs text-muted-foreground">{x.series > 0 ? `Resent ${x.series}×` : '—'}</span>,
            ])}
          />
        ))}
      </CardContent>
    </Card>
  );
}

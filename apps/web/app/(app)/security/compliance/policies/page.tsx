'use client';

/**
 * Security policies (0.127, sec.policy-engine, §120; docs/security-policies.md):
 * what each device should have, in audit mode. A policy is a list of security
 * controls, each Required or Not required, kept as numbered revisions that are
 * never edited. Assignments decide which devices it judges: every device, a
 * customer, a site, a device group, an operating system, a device type or one
 * device, and an exclusion takes a policy off a scope.
 *
 * Audit mode only: a policy reports whether each device has what it requires
 * and changes nothing on any device. The server decides everything shown here
 * (which assignment wins, conflicts, compliance); this page only draws it.
 * Creating, revising and assigning may ask to confirm it is you
 * (security.policy); removing an assignment asks here with useConfirm and
 * never asks to confirm it is you.
 *
 * 0.128 (sec.policy-authority, sec.policy-drift, §121): each control in a
 * policy says what to do when another authority (Group Policy, MDM,
 * Configuration Manager, the Defender portal) manages it: audit it (the
 * default), name Rem0te the authority (another one is a conflict, flagged and
 * never fought), or leave it out where another authority manages it (counted
 * apart, never compliant). The Devices view shows each device's last change.
 *
 * 0.142 (sec.policy-schedule, §134): an assignment may start later and end on
 * a date. The dates go to the server as the wall-clock time in the browser's
 * time zone; the server bounds them and decides on every read whether an
 * assignment is in force. Expired and removed assignments stay listed.
 *
 * 0.170 (sec.policy-rollout, §160): a revision or an assignment can instead
 * be previewed (which devices would become not compliant, compliant or
 * unknown; nothing saved) and proposed as a rollout. One wider than one
 * device waits for a second person; an assignment may go to a pilot group
 * first and be widened later; once applied, the rollout shows predicted
 * against observed, and can be rolled back. Still audit mode: the page says
 * that enforcement is not available and goes through the signed approval
 * path when it is built.
 */
import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, endpointsApi, securityPoliciesApi, sitesApi, automationApi, type SecurityPolicyAssignInput } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { useAsks, confirmSentence } from '@/lib/confirm-policy';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { Definition, Empty, PermissionChecking, Refused, Section, Table } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { cn } from '@/lib/utils';
import type { Child } from '@/lib/security-compliance';
import { shortDate } from '@/lib/security-exceptions';
import { scopeParam, SCOPE_ID } from '@/lib/scope-param';
import { EnforcementNote, RolloutComposer, RolloutsList } from '@/components/security/policy-rollouts';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import {
  AUTHORITY_SETTINGS, AUTHORITY_SETTING_TEXT, DEFAULT_AUTHORITY, DEVICE_STATE_TEXT, DEVICE_STATE_TONE, DEVICE_TYPE_TEXT, NAME_MAX, PHASE_TEXT, PHASE_TONE, PLATFORM_TEXT, REASON_MAX, SCOPE_TEXT, VALUE_TEXT,
  authoritiesFromDoc, browserZone, changeText, scheduleOf, choicesFromDoc, docFromChoices, importedDoc, nameOk, reasonOk, tallyText,
  type AssignmentScope, type AuthoritySetting, type CatalogControl, type Choice, type ComplianceView, type PolicyCatalog, type PolicyDetail, type PolicyList, type RevisionDoc,
} from '@/lib/security-policies';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;

function apiMessage(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  if (typeof d === 'string') return d;
  if (d && typeof d === 'object' && typeof (d as { message?: unknown }).message === 'string') return (d as { message: string }).message;
  return fallback;
}

/** "From 4 Jan 2027 until 4 Feb 2027", from the server's dates. */
function scheduleText(a: { startsAt?: string | null; endsAt?: string | null; phase?: string }): string {
  const from = a.startsAt ? `from ${shortDate(a.startsAt)}` : '';
  const until = a.endsAt ? `until ${shortDate(a.endsAt)}` : 'until removed';
  return [from, until].filter(Boolean).join(' ');
}

function download(name: string, data: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * The checklist of settable controls, by platform. Every row is a labelled
 * select; a control in the policy also gets a labelled select for what to do
 * when another authority manages it (0.128).
 */
function Checklist({ controls, choices, onChange, authorities, onAuthority }: {
  controls: CatalogControl[]; choices: Record<string, Choice>; onChange: (id: string, v: Choice) => void;
  authorities: Record<string, AuthoritySetting>; onAuthority: (id: string, v: AuthoritySetting) => void;
}) {
  const platforms = ['windows', 'macos', 'linux'] as const;
  return (
    <div className="space-y-4" data-testid="security-policy-checklist">
      {platforms.map((p) => {
        const list = controls.filter((c) => c.platform === p);
        if (!list.length) return null;
        const n = list.filter((c) => choices[c.id]).length;
        return (
          <fieldset key={p} className="space-y-1">
            <legend className="text-sm font-medium">{PLATFORM_TEXT[p]} <span className="text-xs font-normal text-muted-foreground">({n} of {list.length} in this policy)</span></legend>
            <ul className="divide-y rounded-md border">
              {list.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                  <span className="min-w-[200px] flex-1 text-sm">
                    <label htmlFor={`sp-${c.id}`}>{c.title}</label>
                    <span className="block text-xs text-muted-foreground">{c.category}, {c.severity}{c.critical ? ', critical' : ''}</span>
                    {choices[c.id] && c.authorityDetected === false && (
                      <span className="block text-xs text-muted-foreground">Another authority cannot be detected for this control{c.authorityUndetectable ? `: ${c.authorityUndetectable}` : '.'}</span>
                    )}
                  </span>
                  <span className="flex flex-wrap items-center gap-2">
                    <select id={`sp-${c.id}`} className={cn(selectClass, 'w-[170px]')} value={choices[c.id] ?? ''} onChange={(e) => onChange(c.id, e.target.value as Choice)} data-control={c.id}>
                      <option value="">Not in this policy</option>
                      <option value="required">{VALUE_TEXT.required}</option>
                      <option value="not_required">{VALUE_TEXT.not_required}</option>
                    </select>
                    {choices[c.id] && (
                      <select aria-label={`${c.title}: when another authority manages it`} className={cn(selectClass, 'w-[260px]')}
                        value={authorities[c.id] ?? DEFAULT_AUTHORITY} onChange={(e) => onAuthority(c.id, e.target.value as AuthoritySetting)} data-authority-control={c.id}>
                        {AUTHORITY_SETTINGS.map((a) => <option key={a} value={a}>{AUTHORITY_SETTING_TEXT[a]}</option>)}
                      </select>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </fieldset>
        );
      })}
    </div>
  );
}

/** A new policy or a new revision of one: the checklist, a reason, and for a new policy its name and a template. */
function Editor({ catalog, policy, customer, isPlatformAdmin, onDone, onCancel }: {
  catalog: PolicyCatalog; policy: PolicyDetail | null; customer: { id: string; name: string } | null; isPlatformAdmin: boolean;
  onDone: (id: string) => void; onCancel: () => void;
}) {
  const asks = useAsks('security.policy');
  const { toast } = useToast();
  const [name, setName] = React.useState('');
  const [reason, setReason] = React.useState('');
  const [note, setNote] = React.useState<string | null>(null);
  const [choices, setChoices] = React.useState<Record<string, Choice>>(() => (policy?.current ? choicesFromDoc(catalog.controls, policy.current.document.settings).choices : {}));
  const [authorities, setAuthorities] = React.useState<Record<string, AuthoritySetting>>(() => (policy?.current ? authoritiesFromDoc(policy.current.document.settings) : {}));
  const fileRef = React.useRef<HTMLInputElement>(null);
  const load = (settings: { control: string; value: string; authority?: string }[], what: string) => {
    const r = choicesFromDoc(catalog.controls, settings);
    setChoices(r.choices);
    setAuthorities(authoritiesFromDoc(settings));
    setNote(r.unknown ? `${what}: ${r.unknown} setting${r.unknown === 1 ? '' : 's'} not offered here ${r.unknown === 1 ? 'was' : 'were'} left out.` : `${what} loaded. Change anything before you save.`);
  };
  const doc: RevisionDoc = docFromChoices(catalog.controls, choices, authorities);
  const m = useMutation({
    mutationFn: (): Promise<{ data?: { data?: unknown } }> => (policy
      ? securityPoliciesApi.revise(policy.id, { document: doc, reason: reason.trim() })
      : securityPoliciesApi.create({ name: name.trim(), ...(customer ? { customerId: customer.id } : {}), document: doc, reason: reason.trim() })),
    onSuccess: (r) => {
      toast({ title: policy ? 'New revision saved' : 'Policy created', description: 'Audit mode: it reports and changes nothing on any device. Recorded in the audit log.' });
      onDone((r.data?.data as PolicyDetail).id);
    },
  });
  const valid = doc.settings.length > 0 && reasonOk(reason) && (policy !== null || nameOk(name));
  const where = policy ? null : customer ? `for ${customer.name}` : isPlatformAdmin ? 'for every customer (a global policy)' : null;
  return (
    <Card data-testid="security-policy-editor">
      <CardHeader className="pb-2">
        <CardTitle className="text-base">{policy ? `New revision of ${policy.name}` : `New security policy ${where ?? ''}`}</CardTitle>
        <p className="text-xs text-muted-foreground">
          Mark each control Required or Not required, or leave it out, and say what to do where another authority (Group Policy, MDM) manages it. A revision is kept as it is saved and never edited; saving again makes the next one.
          {' '}Audit mode only: nothing is changed on any device. {confirmSentence(asks)}
        </p>
      </CardHeader>
      <CardContent>
        <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); if (valid && !m.isPending) m.mutate(); }}>
          {!policy && (
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor="sp-name" className="text-xs">Name (3–{NAME_MAX} characters)</Label>
                <Input id="sp-name" maxLength={NAME_MAX} value={name} onChange={(e) => setName(e.target.value)} data-testid="security-policy-name" />
              </div>
              <div className="space-y-1">
                <Label htmlFor="sp-template" className="text-xs">Start from a template</Label>
                <select id="sp-template" className={cn(selectClass, 'w-full')} defaultValue="" data-testid="security-policy-template"
                  onChange={(e) => { const t = catalog.templates.find((x) => x.id === e.target.value); if (t) { load(t.settings, t.name); if (!name.trim()) setName(t.name); } }}>
                  <option value="" disabled>Choose a template…</option>
                  {catalog.templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                </select>
              </div>
            </div>
          )}
          {!policy && catalog.templates.length > 0 && (
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer">About the templates</summary>
              <ul className="mt-2 space-y-2">
                {catalog.templates.map((t) => (
                  <li key={t.id}>
                    <span className="font-medium text-foreground">{t.name}.</span> {t.summary}
                    <span className="block">Aligned with: {t.guidance.map((g, i) => <React.Fragment key={g.url}>{i > 0 && '; '}<a href={g.url} target="_blank" rel="noopener noreferrer" className="underline">{g.title}</a></React.Fragment>)}.</span>
                  </li>
                ))}
              </ul>
            </details>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => fileRef.current?.click()} data-testid="security-policy-import">Import a revision file…</Button>
            <input ref={fileRef} type="file" accept="application/json,.json" className="hidden" aria-label="Revision file to import"
              onChange={async (e) => {
                const f = e.target.files?.[0]; e.target.value = '';
                if (!f) return;
                try {
                  const d = importedDoc(JSON.parse(await f.text()));
                  if (!d) { setNote('That file is not a security policy revision.'); return; }
                  load(d.settings, 'The imported revision');
                } catch { setNote('That file is not JSON.'); }
              }} />
            <span className="text-xs text-muted-foreground">{doc.settings.length} control{doc.settings.length === 1 ? '' : 's'} in this revision</span>
          </div>
          {note && <p className="text-xs text-muted-foreground" role="status">{note}</p>}
          <Checklist controls={catalog.controls} choices={choices} onChange={(id, v) => setChoices((c) => ({ ...c, [id]: v }))}
            authorities={authorities} onAuthority={(id, v) => setAuthorities((a) => ({ ...a, [id]: v }))} />
          <div className="space-y-1">
            <Label htmlFor="sp-reason" className="text-xs">Why (3–{REASON_MAX} characters; kept with the revision, not in the audit log)</Label>
            <Textarea id="sp-reason" maxLength={REASON_MAX} value={reason} onChange={(e) => setReason(e.target.value)} data-testid="security-policy-reason" />
          </div>
          {m.isError && <p className="text-sm text-destructive" role="alert" data-testid="security-policy-error">{apiMessage(m.error, 'The policy was refused.')}</p>}
          <div className="flex gap-2">
            <Button type="submit" disabled={!valid || m.isPending} data-testid="security-policy-save">{m.isPending ? 'Saving…' : policy ? 'Save revision' : 'Create policy'}</Button>
            <Button type="button" variant="outline" onClick={onCancel}>Cancel</Button>
          </div>
          {policy && (
            <>
              <p className="text-xs text-muted-foreground">Or review it first: preview which devices would change, then propose it as a rollout. One that reaches more than one device waits for a second person to approve it.</p>
              <RolloutComposer policyId={policy.id} change={{ kind: 'revision', document: doc }} ready={doc.settings.length > 0} label="this revision" onProposed={() => onDone(policy.id)} />
            </>
          )}
        </form>
      </CardContent>
    </Card>
  );
}

/** Add an assignment or an exclusion. The targets offered are only those inside the policy's customer. */
function AssignForm({ catalog, policy, customerId, onDone }: { catalog: PolicyCatalog; policy: PolicyDetail; customerId: string | null; onDone: () => void }) {
  const asks = useAsks('security.policy');
  const business = policy.customer?.id ?? customerId;
  const scopes = catalog.scopes.filter((s) => (s === 'global' ? policy.global : s === 'os' || s === 'deviceType' ? true : !!business));
  const [scope, setScope] = React.useState<AssignmentScope>(scopes.includes('customer') ? 'customer' : scopes[0]);
  const [target, setTarget] = React.useState('');
  const [exclude, setExclude] = React.useState(false);
  // 0.142: optional start and end, in the browser's time zone (the server checks the bounds).
  const [startsAt, setStartsAt] = React.useState('');
  const [endsAt, setEndsAt] = React.useState('');
  // 0.170 (§160): a rollout to a customer, site, OS or device type may go to one of the customer's groups first.
  const [pilot, setPilot] = React.useState('');
  const stageable = !!business && !exclude && ['customer', 'site', 'os', 'deviceType'].includes(scope);
  const zone = React.useMemo(() => browserZone(), []);
  const sites = useQuery({
    queryKey: ['sp-sites', business], enabled: !!business && scope === 'site', retry: false,
    queryFn: () => sitesApi.list(business!).then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const groups = useQuery({
    queryKey: ['sp-groups', business], enabled: !!business && (scope === 'group' || stageable), retry: false,
    queryFn: () => automationApi.groups(business!).then((r) => ((r.data.data as { groups: { id: string; name: string; business?: { id: string } | null }[] }).groups ?? []).filter((g) => g.business?.id === business)),
  });
  const devices = useQuery({
    queryKey: ['sp-devices', business], enabled: !!business && scope === 'endpoint', retry: false,
    queryFn: () => endpointsApi.list({ businessId: business!, limit: '200' }).then((r) => ((r.data?.data?.endpoints ?? []) as { id: string; name: string; hostname?: string | null }[])),
  });
  const options: { id: string; name: string }[] | null =
    scope === 'site' ? (sites.data ?? []) : scope === 'group' ? (groups.data ?? []) : scope === 'endpoint' ? (devices.data ?? []).map((d) => ({ id: d.id, name: d.hostname || d.name }))
      : scope === 'os' ? catalog.osValues.map((v) => ({ id: v, name: PLATFORM_TEXT[v] ?? v }))
        : scope === 'deviceType' ? catalog.deviceTypes.map((v) => ({ id: v, name: DEVICE_TYPE_TEXT[v] ?? v })) : null;
  const bodyOf = (staged: boolean): SecurityPolicyAssignInput => {
    const body: SecurityPolicyAssignInput = { scope, exclude, ...(business && scope !== 'global' ? { customerId: business } : {}) };
    if (scope === 'site') body.siteId = target;
    if (scope === 'group') body.groupId = target;
    if (scope === 'endpoint') body.endpointId = target;
    if (scope === 'os' || scope === 'deviceType') body.value = target;
    if (staged) return body; // a staged rollout starts with its pilot and widens later, so it takes no dates
    const s = scheduleOf(startsAt, zone), e = scheduleOf(endsAt, zone);
    if (s) body.startsAt = s;
    if (e) body.endsAt = e;
    return body;
  };
  const staged = stageable && !!pilot;
  const m = useMutation({
    mutationFn: () => securityPoliciesApi.assign(policy.id, bodyOf(false)),
    onSuccess: () => { setTarget(''); setStartsAt(''); setEndsAt(''); m.reset(); onDone(); },
  });
  const valid = options === null || !!target;
  return (
    <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); if (valid && !m.isPending) m.mutate(); }} data-testid="security-policy-assign">
      <div className="flex flex-col gap-1">
        <Label htmlFor="sp-scope" className="text-xs text-muted-foreground">Assign to</Label>
        <select id="sp-scope" className={cn(selectClass, 'w-[220px]')} value={scope} onChange={(e) => { setScope(e.target.value as AssignmentScope); setTarget(''); }}>
          {scopes.map((s) => <option key={s} value={s}>{SCOPE_TEXT[s]}</option>)}
        </select>
      </div>
      {options !== null && (
        <div className="flex flex-col gap-1">
          <Label htmlFor="sp-target" className="text-xs text-muted-foreground">Which</Label>
          <select id="sp-target" className={cn(selectClass, 'w-[220px]')} value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">Choose…</option>
            {options.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
          </select>
        </div>
      )}
      <div className="flex flex-col gap-1">
        <Label htmlFor="sp-starts" className="text-xs text-muted-foreground">Starts (optional)</Label>
        <Input id="sp-starts" type="datetime-local" className="h-9 w-[210px]" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} data-testid="security-policy-starts" />
      </div>
      <div className="flex flex-col gap-1">
        <Label htmlFor="sp-ends" className="text-xs text-muted-foreground">Ends (optional)</Label>
        <Input id="sp-ends" type="datetime-local" className="h-9 w-[210px]" value={endsAt} onChange={(e) => setEndsAt(e.target.value)} data-testid="security-policy-ends" />
      </div>
      <label className="flex items-center gap-2 pb-2 text-sm">
        <input type="checkbox" checked={exclude} onChange={(e) => setExclude(e.target.checked)} data-testid="security-policy-exclude" />
        Exclude instead (take this policy off these devices)
      </label>
      {stageable && (
        <div className="flex flex-col gap-1">
          <Label htmlFor="sp-pilot" className="text-xs text-muted-foreground">Pilot group first (rollout only)</Label>
          <select id="sp-pilot" className={cn(selectClass, 'w-[220px]')} value={pilot} onChange={(e) => setPilot(e.target.value)} data-testid="security-policy-pilot">
            <option value="">No pilot</option>
            {(groups.data ?? []).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        </div>
      )}
      <Button type="submit" size="sm" className="h-9" disabled={!valid || m.isPending || staged} title={staged ? 'A pilot is a rollout: preview and propose it below.' : undefined}>{m.isPending ? 'Saving…' : exclude ? 'Add exclusion' : 'Add assignment'}</Button>
      <p className="w-full text-xs text-muted-foreground">
        The most specific assignment decides each control: one device, then a device group, a device type, an operating system, a site, the customer, then every device.
        Two assignments at the same level that disagree are a conflict, shown as one and never resolved.
        Leave the dates empty to start now and keep it until removed; times are in {zone}. A start can be up to a year ahead and an end up to a year after the start.
        A scheduled assignment judges nothing until it starts and stops judging when it ends; it is still audit mode, and nothing changes on any device. {confirmSentence(asks)}
      </p>
      {m.isError && <p className="w-full text-sm text-destructive" role="alert">{apiMessage(m.error, 'The assignment was refused.')}</p>}
      <RolloutComposer policyId={policy.id} change={{ kind: 'assignment', ...bodyOf(staged), ...(staged ? { pilotGroupId: pilot } : {}) }} ready={valid}
        label={staged ? 'this staged assignment' : exclude ? 'this exclusion' : 'this assignment'}
        onProposed={() => { setTarget(''); setPilot(''); setStartsAt(''); setEndsAt(''); onDone(); }} />
    </form>
  );
}

function PolicyPanel({ id, catalog, customerId, isPlatformAdmin, onClose }: { id: string; catalog: PolicyCatalog; customerId: string | null; isPlatformAdmin: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const [revising, setRevising] = React.useState(false);
  const detail = useQuery({ queryKey: ['security-policy', id], queryFn: () => securityPoliciesApi.get(id).then((r) => r.data?.data as PolicyDetail), retry });
  const devices = useQuery({
    queryKey: ['security-policies', 'compliance', customerId, id],
    queryFn: () => securityPoliciesApi.compliance({ ...(customerId ? { customerId } : {}), policyId: id }).then((r) => r.data?.data as ComplianceView), retry,
  });
  const refresh = () => { qc.invalidateQueries({ queryKey: ['security-policy', id] }); qc.invalidateQueries({ queryKey: ['security-policies'] }); qc.invalidateQueries({ queryKey: ['endpoint-security-policy'] }); };
  const remove = useMutation({
    mutationFn: (a: string) => securityPoliciesApi.unassign(a),
    onSuccess: () => { refresh(); toast({ title: 'Assignment removed', description: 'Recorded in the audit log.' }); },
    onError: (e) => toast({ title: 'Not removed', description: apiMessage(e, 'The assignment could not be removed.'), variant: 'destructive' }),
  });
  const p = detail.data;
  if (detail.error) return <Refused error={detail.error} />;
  if (!p) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const open = p.assignments.filter((a) => !a.endedAt);
  const ended = p.assignments.filter((a) => a.endedAt);
  return (
    <div className="space-y-4 rounded-md border p-4" data-testid="security-policy-panel" data-id={p.id}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold">{p.name}</h2>
          <p className="text-xs text-muted-foreground">
            {p.global ? 'Global: may be assigned in every customer' : `Customer: ${p.customer?.name}`} · Audit mode · Revision {p.current?.number ?? '—'}
            {p.current && <> · digest <span className="font-mono">{p.current.digest.slice(0, 12)}</span></>}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {p.current && (
            <Button size="sm" variant="outline" data-testid="security-policy-export"
              onClick={async () => { try { const r = await securityPoliciesApi.exportRevision(p.id, p.current!.number); download(`security-policy-r${p.current!.number}.json`, r.data?.data); } catch (e) { toast({ title: 'Not exported', description: apiMessage(e, 'Try again.'), variant: 'destructive' }); } }}>
              Export revision {p.current.number}
            </Button>
          )}
          {p.canConfigure && !revising && <Button size="sm" variant="outline" onClick={() => setRevising(true)} data-testid="security-policy-revise">New revision…</Button>}
          <Button size="sm" variant="outline" onClick={onClose}>Close</Button>
        </div>
      </div>

      <EnforcementNote />

      {revising && <Editor catalog={catalog} policy={p} customer={null} isPlatformAdmin={isPlatformAdmin} onCancel={() => setRevising(false)} onDone={() => { setRevising(false); refresh(); }} />}

      <Section title="Rollouts" note="Reviewed changes: previewed, approved by a second person when wider than one device, verified, and rolled back">
        <RolloutsList policyId={p.id} scopeText={(k) => SCOPE_TEXT[k as AssignmentScope] ?? k} onChanged={refresh} />
      </Section>

      <Section title="Settings" note={`${p.current?.settings.length ?? 0} control${p.current?.settings.length === 1 ? '' : 's'}`}>
        <Table head={['Control', 'Platform', 'Value', 'Another authority']} empty="This policy has no revision yet."
          rows={(p.current?.settings ?? []).map((x) => [
            <span key="c" className="block min-w-[200px] text-left">{x.title}<span className="block text-xs text-muted-foreground">{x.category}</span></span>,
            PLATFORM_TEXT[x.platform] ?? x.platform,
            VALUE_TEXT[x.value],
            <span key="a" className="text-xs" data-testid="security-policy-setting-authority" data-authority={x.authority ?? DEFAULT_AUTHORITY}>{AUTHORITY_SETTING_TEXT[x.authority ?? DEFAULT_AUTHORITY]}</span>,
          ])} />
      </Section>

      <Section title="Assignments" note={`${open.filter((a) => !a.exclude).length} assignment${open.filter((a) => !a.exclude).length === 1 ? '' : 's'}, ${open.filter((a) => a.exclude).length} exclusion${open.filter((a) => a.exclude).length === 1 ? '' : 's'}`}>
        <Table head={['Applies to', 'Kind', 'When', 'Added', ...(p.canConfigure ? ['Remove'] : [])]} empty="Not assigned anywhere: this policy judges no device."
          rows={open.map((a) => [
            <span key="t" className="block min-w-[180px] text-left" data-testid="security-policy-assignment" data-id={a.id} data-phase={a.phase ?? 'active'}>{a.target}<span className="block text-xs text-muted-foreground">{SCOPE_TEXT[a.scopeKind]}</span></span>,
            <StatusBadge key="k" tone={a.exclude ? 'neutral' : 'info'} label={a.exclude ? 'Exclusion' : 'Assignment'} />,
            <span key="p" className="block min-w-[150px] whitespace-normal text-xs" data-testid="security-policy-assignment-phase">
              <StatusBadge tone={PHASE_TONE[a.phase ?? 'active']} label={PHASE_TEXT[a.phase ?? 'active']} />
              <span className="block text-muted-foreground">{scheduleText(a)}</span>
            </span>,
            <span key="w" className="text-xs">{shortDate(a.createdAt)}{a.createdBy ? `, ${a.createdBy}` : ''}</span>,
            ...(p.canConfigure ? [a.canRemove
              ? <Button key="r" size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={remove.isPending} data-testid="security-policy-unassign"
                onClick={async () => {
                  const ok = await confirmAsk({ title: `Remove this ${a.exclude ? 'exclusion' : 'assignment'}?`, description: `${p.name} on ${a.target}. The devices it covered are judged again without it. Nothing changes on any device.`, confirmLabel: 'Remove', destructive: true });
                  if (ok) remove.mutate(a.id);
                }}>Remove</Button>
              : <span key="r" className="text-xs text-muted-foreground">—</span>] : []),
          ])} />
        {p.canConfigure && <AssignForm catalog={catalog} policy={p} customerId={customerId} onDone={refresh} />}
        {ended.length > 0 && (
          <details className="text-xs text-muted-foreground">
            <summary className="cursor-pointer">{ended.length} ended (removed or expired)</summary>
            <ul className="mt-1 space-y-1" data-testid="security-policy-ended">{ended.map((a) => <li key={a.id} data-end-reason={a.endReason ?? 'removed'}>{a.exclude ? 'Exclusion' : 'Assignment'} on {a.target}: {a.endReason === 'expired' ? `expired ${shortDate(a.endedAt!)}` : `removed ${shortDate(a.endedAt!)}${a.endedBy ? ` by ${a.endedBy}` : ''}`}{a.startedAt ? `, in force from ${shortDate(a.startedAt)}` : ', never in force'}</li>)}</ul>
          </details>
        )}
      </Section>

      <Section title="Devices" note={devices.data ? `${devices.data.policyDevices?.length ?? 0} judged by this policy` : undefined}>
        {devices.error ? <Refused error={devices.error} /> : (
          <Table head={['Device', 'State', 'Another authority', 'Last change']} empty="No device you can see is judged by this policy."
            rows={(devices.data?.policyDevices ?? []).map((d) => [
              <Link key="d" href={`/endpoints/${d.id}?tab=security`} className="font-medium hover:underline" data-testid="security-policy-device">{d.name}</Link>,
              <StatusBadge key="s" tone={DEVICE_STATE_TONE[d.state]} label={DEVICE_STATE_TEXT[d.state]} />,
              <span key="a" className="block min-w-[140px] whitespace-normal text-xs">
                {[(d.ignored ?? 0) > 0 ? `${d.ignored} left to another authority` : '', (d.authorityConflicts ?? 0) > 0 ? `${d.authorityConflicts} conflict${d.authorityConflicts === 1 ? '' : 's'} with another authority` : ''].filter(Boolean).join('; ') || '—'}
              </span>,
              <span key="c" className="block min-w-[160px] whitespace-normal text-xs" data-testid="security-policy-device-drift">{d.lastChange ? changeText(d.lastChange) : 'No change recorded'}</span>,
            ])} />
        )}
      </Section>

      <Section title="Revisions" note={`${p.revisions.length}`}>
        <ul className="space-y-1 text-sm">
          {p.revisions.map((r) => (
            <li key={r.number} className="rounded-md border px-3 py-2">
              <span className="font-medium">Revision {r.number}</span> <span className="text-xs text-muted-foreground">{shortDate(r.createdAt)}{r.createdBy ? `, ${r.createdBy}` : ''} · <span className="font-mono">{r.digest.slice(0, 12)}</span></span>
              <span className="block break-words text-xs text-muted-foreground">{r.reason}</span>
              {p.canConfigure && p.current && r.number !== p.current.number && (
                <details className="mt-1 text-xs" data-testid="security-policy-revision-back">
                  <summary className="cursor-pointer text-muted-foreground">Go back to these settings…</summary>
                  <RolloutComposer policyId={p.id} change={{ kind: 'revision', toRevision: r.number }} ready label={`going back to revision ${r.number}`} onProposed={refresh} />
                </details>
              )}
            </li>
          ))}
        </ul>
      </Section>
    </div>
  );
}

export default function SecurityPoliciesPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const qc = useQueryClient();
  const [creating, setCreating] = React.useState(false);
  // 0.165 (ux.queue-links): ?customerId=…&policy=… from the work queue's drift rows. The Center's scope() and the policy's own read apply their rules.
  // Read from the browser after hydration; a choice made here overrides it,
  // and `undefined` is "nothing chosen yet", since a closed panel is null (0.198.2).
  const search = useLocationSearch();
  const urlCustomerId = useBrowserValue(() => scopeParam(search, 'customerId'), null);
  const urlPolicy = useBrowserValue(() => {
    const p = new URLSearchParams(search).get('policy');
    return p && SCOPE_ID.test(p) ? p : null;
  }, null);
  const [customerChoice, setCustomerId] = React.useState<string | null>(null);
  const customerId = customerChoice ?? urlCustomerId ?? '';
  const [openChoice, setOpenId] = React.useState<string | null | undefined>(undefined);
  const openId = openChoice === undefined ? urlPolicy : openChoice;
  const params: Record<string, string> = customerId ? { customerId } : {};
  const catalog = useQuery({ queryKey: ['security-policies', 'catalog'], queryFn: () => securityPoliciesApi.catalog().then((r) => r.data?.data as PolicyCatalog), enabled: allowed, retry });
  const list = useQuery({ queryKey: ['security-policies', 'list', params], queryFn: () => securityPoliciesApi.list(params).then((r) => r.data?.data as PolicyList), enabled: allowed, placeholderData: keepPreviousData, retry });
  const compliance = useQuery({ queryKey: ['security-policies', 'compliance', params], queryFn: () => securityPoliciesApi.compliance(params).then((r) => r.data?.data as ComplianceView), enabled: allowed, placeholderData: keepPreviousData, retry });
  const customers = useQuery({
    queryKey: ['security-compliance', 'customers'],
    queryFn: () => api.get('/security/compliance/customers').then((r) => r.data?.data?.customers as Child[]),
    enabled: allowed && isPlatformAdmin, retry,
  });
  const d = list.data;
  const tallies = new Map((compliance.data?.policies ?? []).map((p) => [p.id, p.devices]));
  const apart = new Map((compliance.data?.policies ?? []).map((p) => [p.id, p]));
  const createFor = d?.customer ?? null;
  const mayCreate = !!d && (createFor ? d.canCreate : isPlatformAdmin ? d.canCreateGlobal : d.canCreate);

  return (
    <div className="p-6 space-y-6" data-testid="security-policies-page">
      <PageHeader
        title="Security policies"
        description="What each device should have, judged against its security findings. Audit mode: a policy reports, and changes nothing on any device."
        actions={<Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance">Security &amp; Compliance</Link></Button>}
      />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
        <Refused error={{ response: { status: 403, data: { message: 'Security policies need the See the Security & Compliance Center permission.' } } }} />
      ) : (
        <>
          <div className="flex flex-wrap items-end gap-3">
            {isPlatformAdmin && (
              <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                Customer
                <select className={cn(selectClass, 'w-[200px]')} value={customerId} onChange={(e) => { setCustomerId(e.target.value); setOpenId(null); setCreating(false); }} data-testid="security-policies-customer">
                  <option value="">All customers</option>
                  {(customers.data ?? []).filter((c) => c.ref).map((c) => <option key={c.ref!.id} value={c.ref!.id}>{c.ref!.name}</option>)}
                </select>
              </label>
            )}
            {mayCreate && !creating && <Button size="sm" className="h-9" onClick={() => { setCreating(true); setOpenId(null); }} data-testid="security-policy-new">New policy…</Button>}
          </div>
          <Definition>
            <p>A policy lists security controls as Required or Not required. Assign it to every device, a customer, a site, a device group, an operating system, a device type or one device; an exclusion takes it off a scope. On each device the most specific assignment decides each control, and two at the same level that disagree are a conflict until one of them changes.</p>
            <p>A device is compliant only when every control required of it has a current Pass. A failure is not compliant; a stale, missing or unsupported finding is unknown; an accepted risk is excepted, never compliant. Nothing is changed on any device: enforcement is not available.</p>
            <p>Where Group Policy, MDM, Configuration Manager or the Defender portal manages a setting, the device shows it. A policy may audit it anyway (the default), name Rem0te the authority (another authority is then a conflict, flagged and never fought), or leave the control out on that device (counted apart, never compliant).</p>
          </Definition>

          {compliance.data && (
            <div className="flex flex-wrap gap-2 text-sm" data-testid="security-policies-overall">
              <span className="text-muted-foreground">{compliance.data.devices} device{compliance.data.devices === 1 ? '' : 's'} in view:</span>
              {(['conflict', 'not_compliant', 'unknown', 'excepted', 'compliant'] as const).map((s) => (
                <StatusBadge key={s} tone={DEVICE_STATE_TONE[s]} label={`${compliance.data!.overall[s]} ${DEVICE_STATE_TEXT[s].toLowerCase()}`} data-state={s} />
              ))}
              <span className="text-muted-foreground">{compliance.data.uncovered} with no policy</span>
            </div>
          )}
          {compliance.error ? <Refused error={compliance.error} /> : null}

          {creating && catalog.data && (
            <Editor catalog={catalog.data} policy={null} customer={createFor} isPlatformAdmin={isPlatformAdmin} onCancel={() => setCreating(false)}
              onDone={(id) => { setCreating(false); setOpenId(id); qc.invalidateQueries({ queryKey: ['security-policies'] }); }} />
          )}

          {list.error ? <Refused error={list.error} /> : null}
          {list.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && (d.policies.length === 0 ? (
            <Empty>No security policy yet.{mayCreate ? ' Start one from a template with New policy.' : ''}</Empty>
          ) : (
            <Table
              head={['Policy', 'Revision', 'Controls', 'Assignments', 'Devices', 'Open']}
              empty="No policies."
              rows={d.policies.map((p) => [
                <span key="n" className="block min-w-[180px] text-left" data-testid="security-policy-row" data-id={p.id}>{p.name}<span className="block text-xs text-muted-foreground">{p.global ? 'Global' : p.customer?.name}</span></span>,
                p.revision,
                p.settings,
                `${p.assignments}${p.exclusions ? ` (+${p.exclusions} excluded)` : ''}${p.scheduled ? `, ${p.scheduled} scheduled` : ''}`,
                <span key="t" className="block min-w-[160px] whitespace-normal text-xs">
                  {tallies.get(p.id) ? tallyText(tallies.get(p.id)!) : '—'}
                  {(apart.get(p.id)?.externalIgnored ?? 0) > 0 && <span className="block text-muted-foreground">{apart.get(p.id)!.externalIgnored} with a control left to another authority</span>}
                  {(apart.get(p.id)?.authorityConflicts ?? 0) > 0 && <span className="block text-muted-foreground">{apart.get(p.id)!.authorityConflicts} with a conflict with another authority</span>}
                </span>,
                <Button key="o" size="sm" variant="outline" className="h-7 px-2 text-xs" onClick={() => { setOpenId(p.id); setCreating(false); }} data-testid="security-policy-open">Open</Button>,
              ])}
            />
          ))}

          {openId && catalog.data && <PolicyPanel key={openId} id={openId} catalog={catalog.data} customerId={customerId || null} isPlatformAdmin={isPlatformAdmin} onClose={() => setOpenId(null)} />}
        </>
      )}
    </div>
  );
}

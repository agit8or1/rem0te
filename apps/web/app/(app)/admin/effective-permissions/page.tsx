'use client';

import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { businessesApi, effectivePermissionsApi, endpointsApi, sitesApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { ErrorState } from '@/components/common/error-state';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { LEVEL_WORDS, PATH_WORDS, deviceVerdict, type Explained, type Matrix, type Person } from '@/lib/effective-permissions';

/**
 * Administration → Effective permissions (0.172, §162). **Read only.**
 *
 * "What can this person do on this customer, site or device, and why." Every
 * answer is the server's, which rebuilt the person as their own request
 * would be and asked the real guards as them (the capability check, the
 * per-device rule, the device list's own filter); this page only lays it
 * out. A Platform Admin may look at anyone; a Business Owner at their own
 * customer's people. Nothing here grants, removes or changes access: that
 * is Users, Technicians and a device's Access tab.
 */
const selectClass = 'flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm';

export default function EffectivePermissionsPage() {
  const { isPlatformAdmin, isBusinessOwner, technician, businessId: ownBusiness } = usePermissions();
  const allowed = isPlatformAdmin || (isBusinessOwner && !technician);
  const [business, setBusiness] = useState<string>('');
  const [userId, setUserId] = useState('');
  const [siteId, setSiteId] = useState('');
  const [endpointId, setEndpointId] = useState('');
  const [onlyHeld, setOnlyHeld] = useState(true);
  const biz = isPlatformAdmin ? business : (ownBusiness ?? '');

  const businesses = useQuery({
    queryKey: ['businesses-for-permissions'], enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const people = useQuery({
    queryKey: ['effective-people', biz], enabled: allowed && !!biz, retry: false,
    queryFn: () => effectivePermissionsApi.people(biz).then((r) => r.data.data as { people: Person[]; cut: boolean }),
  });
  const sites = useQuery({
    queryKey: ['sites', biz], enabled: allowed && !!biz,
    queryFn: () => sitesApi.list(biz).then((r) => (r.data?.data ?? []) as { id: string; name: string }[]),
  });
  const devices = useQuery({
    queryKey: ['effective-devices', biz], enabled: allowed && !!biz,
    queryFn: () => endpointsApi.list({ businessId: biz, limit: '200' }).then((r) => ((r.data?.data?.endpoints ?? []) as { id: string; name: string; hostname: string | null; siteId: string | null }[])),
  });
  const q = { businessId: biz, ...(siteId ? { siteId } : {}), ...(endpointId ? { endpointId } : {}) };
  const explained = useQuery({
    queryKey: ['effective-explain', userId, q], enabled: allowed && !!biz && !!userId, retry: false,
    queryFn: () => effectivePermissionsApi.explain({ userId, ...q }).then((r) => r.data.data as Explained),
  });
  const matrix = useQuery({
    queryKey: ['effective-matrix', q], enabled: allowed && !!biz && !userId, retry: false,
    queryFn: () => effectivePermissionsApi.matrix(q).then((r) => r.data.data as Matrix),
  });
  const deviceChoices = useMemo(() => (devices.data ?? []).filter((d) => !siteId || d.siteId === siteId), [devices.data, siteId]);

  if (!allowed) return <div className="p-6 text-sm text-muted-foreground">Effective permissions are shown to a Platform Admin, and to a Business Owner for their own customer.</div>;

  return (
    <div className="max-w-6xl space-y-6 p-6">
      <PageHeader title="Effective permissions" description="What a person can do on a customer, a site or a device, and why: the role, membership, grant or technician assignment behind each permission. Read only: change access in Users, Technicians or a device's Access tab." />

      <Card>
        <CardHeader><CardTitle className="text-sm">Look at</CardTitle></CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-4">
          {isPlatformAdmin && (
            <div className="space-y-1">
              <Label htmlFor="ep-business" className="text-xs">Customer</Label>
              <select id="ep-business" className={selectClass} value={business} onChange={(e) => { setBusiness(e.target.value); setUserId(''); setSiteId(''); setEndpointId(''); }} data-testid="ep-business">
                <option value="">Choose…</option>
                {(businesses.data ?? []).map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
              </select>
            </div>
          )}
          <div className="space-y-1">
            <Label htmlFor="ep-person" className="text-xs">Person</Label>
            <select id="ep-person" className={selectClass} value={userId} onChange={(e) => setUserId(e.target.value)} disabled={!biz} data-testid="ep-person">
              <option value="">Everyone here</option>
              {(people.data?.people ?? []).map((p) => <option key={p.userId} value={p.userId}>{p.name ? `${p.name} (${p.email})` : p.email} · {LEVEL_WORDS[p.level] ?? p.level}</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="ep-site" className="text-xs">Site</Label>
            <select id="ep-site" className={selectClass} value={siteId} onChange={(e) => { setSiteId(e.target.value); setEndpointId(''); }} disabled={!biz} data-testid="ep-site">
              <option value="">The whole customer</option>
              {(sites.data ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="ep-device" className="text-xs">Device</Label>
            <select id="ep-device" className={selectClass} value={endpointId} onChange={(e) => setEndpointId(e.target.value)} disabled={!biz} data-testid="ep-device">
              <option value="">No device</option>
              {deviceChoices.map((d) => <option key={d.id} value={d.id}>{d.hostname ?? d.name}</option>)}
            </select>
          </div>
        </CardContent>
      </Card>

      {!biz && <p className="text-sm text-muted-foreground">Choose a customer.</p>}
      {people.isError && <ErrorState title="The people of this customer could not be read." retry={() => void people.refetch()} retrySafe testId="ep-people-error" />}
      {people.data?.cut && <p className="text-xs text-muted-foreground">Only the first 100 people are listed.</p>}

      {biz && userId && (
        <Card data-testid="ep-explain">
          <CardHeader><CardTitle className="text-sm">{explained.data ? `${explained.data.person.name ?? explained.data.person.email}` : 'One person'}</CardTitle></CardHeader>
          <CardContent className="space-y-3 text-sm">
            {explained.isLoading && <p className="text-muted-foreground">Asking the access rules…</p>}
            {explained.isError && <ErrorState title="This person's permissions could not be read." retry={() => void explained.refetch()} retrySafe testId="ep-explain-error" />}
            {explained.data && <Explain d={explained.data} onlyHeld={onlyHeld} setOnlyHeld={setOnlyHeld} />}
          </CardContent>
        </Card>
      )}

      {biz && !userId && (
        <Card data-testid="ep-matrix">
          <CardHeader><CardTitle className="text-sm">Everyone here{matrix.data?.endpoint ? ` on ${matrix.data.endpoint.name}` : matrix.data?.site ? ` at ${matrix.data.site.name}` : ''}</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            {matrix.isLoading && <p className="text-muted-foreground">Asking the access rules for each person…</p>}
            {matrix.isError && <ErrorState title="The permissions here could not be read." retry={() => void matrix.refetch()} retrySafe testId="ep-matrix-error" />}
            {matrix.data && <MatrixView m={matrix.data} />}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function Explain({ d, onlyHeld, setOnlyHeld }: { d: Explained; onlyHeld: boolean; setOnlyHeld: (v: boolean) => void }) {
  const rows = d.capabilities.filter((c) => !onlyHeld || c.customer.held || c.device?.addressable);
  return (
    <>
      <p data-testid="ep-level">{LEVEL_WORDS[d.level] ?? d.level}{d.path === 'none' ? ': no access to this customer.' : '.'}</p>
      {d.endpoint && <p className="text-xs text-muted-foreground">Device {d.endpoint.name}: {d.endpoint.accessMode === 'COMPANY_WIDE' ? 'everyone in the customer may use it' : 'only people given access to it, the Business Owner and assigned technicians'}.</p>}
      {d.deviceGrant && <p className="text-xs">They have their own access to this device{d.deviceGrant.expiresAt ? `, until ${new Date(d.deviceGrant.expiresAt).toLocaleString()}` : ''}{d.deviceGrant.hasSchedule ? ', on a weekly schedule' : ''}.</p>}
      {d.notCounting.length > 0 && (
        <div className="text-xs" data-testid="ep-not-counting">
          <p className="font-medium">Assignments that do not count now</p>
          <ul className="list-disc pl-5">{d.notCounting.map((g) => <li key={g.assignmentId}>{g.via === 'GROUP' ? `Through the group "${g.group ?? 'unnamed'}"` : 'Direct'}{g.preset ? `, preset ${g.preset}` : ''}: {g.reason.replace(/_/g, ' ')}</li>)}</ul>
        </div>
      )}
      <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={onlyHeld} onChange={(e) => setOnlyHeld(e.target.checked)} />Only what they can do</label>
      <ScrollRegion label="Permissions and why" className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="text-muted-foreground">
              <th className="py-1 pr-2 font-medium">Permission</th>
              <th className="py-1 pr-2 font-medium">On the customer</th>
              {d.site && <th className="py-1 pr-2 font-medium">At {d.site.name}</th>}
              {d.endpoint && <th className="py-1 pr-2 font-medium">On {d.endpoint.name}</th>}
              <th className="py-1 pr-2 font-medium">Why</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((c) => {
              const v = c.device ? deviceVerdict(c.device) : null;
              return (
                <tr key={c.capability} className="border-t align-top" data-testid="ep-capability" data-capability={c.capability} data-held={c.customer.held ? 'true' : 'false'}>
                  <td className="py-1 pr-2">{c.label}<div className="text-muted-foreground"><code>{c.capability}</code></div></td>
                  <td className="py-1 pr-2"><StatusBadge tone={c.customer.held ? 'success' : 'neutral'} label={c.customer.held ? `Yes · ${c.customer.devices} of ${c.customer.of} devices` : 'No'} /></td>
                  {d.site && <td className="py-1 pr-2">{c.site ? `${c.site.allowed} of ${c.site.of ?? 0} devices` : '—'}</td>}
                  {d.endpoint && v && <td className="py-1 pr-2" data-testid="ep-device-verdict" data-allowed={c.device!.allowed ? 'true' : 'false'}><StatusBadge tone={v.tone} label={v.label} />{v.note && <div className="text-muted-foreground">{v.note}</div>}{c.device!.path && <div className="text-muted-foreground">{PATH_WORDS[c.device!.path] ?? c.device!.path}</div>}</td>}
                  <td className="py-1 pr-2">{c.customer.why}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
      {d.platformPermissions.length > 0 && <p className="text-xs">Platform permissions: {d.platformPermissions.join(', ')}.</p>}
      <ul className="list-disc pl-5 text-xs text-muted-foreground">{d.notes.map((n) => <li key={n}>{n}</li>)}</ul>
    </>
  );
}

function MatrixView({ m }: { m: Matrix }) {
  const used = m.capabilities.filter((c) => m.people.some((p) => p.allowed.includes(c.capability)));
  if (m.people.length === 0) return <p className="text-muted-foreground">Nobody you may look at has access here.</p>;
  return (
    <>
      <p className="text-xs text-muted-foreground">Each tick is the access rules&apos; own answer for that person{m.endpoint ? ', with the permission and the device from one grant' : ''}. Choose a person above for the reasons.</p>
      <ScrollRegion label="Permissions by person" className="overflow-x-auto">
        <table className="text-left text-xs">
          <thead>
            <tr className="text-muted-foreground">
              <th className="py-1 pr-2 font-medium">Person</th>
              {used.map((c) => <th key={c.capability} className="py-1 pr-2 font-medium" title={c.capability}>{c.label}</th>)}
            </tr>
          </thead>
          <tbody>
            {m.people.map((p) => (
              <tr key={p.userId} className="border-t" data-testid="ep-matrix-row">
                <td className="py-1 pr-2 whitespace-nowrap">{p.name ?? p.email}<div className="text-muted-foreground">{LEVEL_WORDS[p.level] ?? p.level}</div></td>
                {used.map((c) => <td key={c.capability} className="py-1 pr-2">{p.allowed.includes(c.capability) ? <StatusBadge tone="success" label="Yes" /> : <span className="text-muted-foreground">No</span>}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      {m.cut && <p className="text-xs text-muted-foreground">Only the first 100 people are listed.</p>}
    </>
  );
}

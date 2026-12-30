'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { integrationsApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { useNavCtx } from '@/lib/navigation';
import { allPages } from '@/components/layout/nav-model';
import { PageHeader } from '@/components/common/page-header';
import { ErrorState } from '@/components/common/error-state';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  capsReason, connectionHealth, keyList, offeredLine, otherIntegrations, peerFileState,
  type IntegrationOverview, type PeerCapsView, type PeerView,
} from '@/lib/integrations-overview';
import { useNow } from '@/lib/client-hooks';
import { connectApi } from '@/lib/connect';

/**
 * Administration → Integrations (0.113): where this server connects to other
 * systems, and what each connection looks like now. **Read-only.**
 *
 * The ClientSt0r peers are the server's root-owned peers file, deliberately
 * not editable from the console (a stolen admin session must not be able to
 * add a peer or swap its key); this page shows what the file says, what each
 * peer says it offers (a separate read, so a slow peer never holds the page),
 * and the organization and technician mappings. With no peer, one quiet line
 * says where it is set up (STANDALONE_REQUIREMENTS.md S-1, S-3).
 *
 * Every other integration is listed with a link to the page that sets it up.
 */
const when = (s: string) => new Date(s).toLocaleDateString();

export default function IntegrationsPage() {
  const { isPlatformAdmin } = usePermissions();
  const ctx = useNavCtx();
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ['integration-overview'],
    queryFn: () => integrationsApi.overview().then((r) => r.data.data),
    enabled: isPlatformAdmin, retry: false,
  });
  const visible = new Set(allPages(ctx).map((p) => p.href));
  const others = otherIntegrations(visible);

  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground">Integrations are set up by a Platform Admin.</div>;

  return (
    <div className="max-w-5xl space-y-6 p-6">
      <PageHeader title="Integrations" description="Other systems this server connects to, and where each one is set up. Rem0te works fully without any of them." />

      <Card data-testid="integrations-peers">
        <CardHeader><CardTitle className="text-sm">Ticket integration pairings</CardTitle></CardHeader>
        <CardContent className="space-y-4 text-sm">
          {isLoading && <p className="text-muted-foreground">Loading…</p>}
          {isError && <ErrorState title="The integration overview could not be loaded." retry={() => void refetch()} retrySafe testId="integrations-error" />}
          {data && <Peers o={data} />}
        </CardContent>
      </Card>

      <ConnectedApplicationsCard enabled={isPlatformAdmin} />

      {others.length > 0 && (
        <Card data-testid="integrations-others">
          <CardHeader><CardTitle className="text-sm">Other integrations</CardTitle></CardHeader>
          <CardContent>
            <ul className="divide-y text-sm">
              {others.map((i) => (
                <li key={i.href} className="flex flex-col gap-0.5 py-2.5 sm:flex-row sm:items-baseline sm:gap-4">
                  <Link href={i.href} className="shrink-0 font-medium underline-offset-2 hover:underline sm:w-48" data-testid={`integrations-link-${i.href}`}>{i.label}</Link>
                  <span className="text-muted-foreground">{i.what}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function Peers({ o }: { o: IntegrationOverview }) {
  const state = peerFileState(o);
  if (state === 'none') {
    return (
      <p className="text-muted-foreground" data-testid="integrations-clientst0r-none">
        No ClientSt0r peer is configured. Peers are added on the server, not here: see <Link href="/docs/integration-clientst0r" className="underline">the integration guide</Link>.
      </p>
    );
  }
  if (state === 'unreadable') {
    return (
      <div className="space-y-1" data-testid="integrations-unreadable">
        <StatusBadge tone="critical" label="Peers file unreadable" />
        <p className="text-muted-foreground">INTEGRATION_PEERS_FILE is set, but the file could not be loaded, so every integration call is refused. The API log names the problem; see <Link href="/docs/integration-clientst0r" className="underline">the integration guide</Link>.</p>
      </div>
    );
  }
  if (state === 'empty') {
    return <p className="text-muted-foreground" data-testid="integrations-empty">The peers file is set and loads, but names no enabled peer. See <Link href="/docs/integration-clientst0r" className="underline">the integration guide</Link>.</p>;
  }
  return (
    <div className="space-y-6">
      <p className="text-muted-foreground">
        Peers come from the root-owned peers file on the server and are changed there, never from the console, so a signed-in session cannot add a peer or swap its key. A peer requests and records; Rem0te authorizes, approves and runs. Steps: <Link href="/docs/integration-clientst0r" className="underline">the integration guide</Link>.
      </p>
      {o.peers.map((p) => <Peer key={p.id} p={p} />)}
      <Mappings o={o} />
    </div>
  );
}

function Peer({ p }: { p: PeerView }) {
  const rows: [string, string][] = [
    ['Audience', p.audience],
    ['Inference', p.inferenceHost],
    ['Events', p.eventsHost],
    ['Capabilities', p.capabilitiesHost ?? 'not named'],
    ['Model profiles', p.modelProfiles.join(', ')],
    ['Client certificate pinned', p.mtlsPinned ? 'Yes' : 'No'],
    ['Request keys', keyList(p.requestKeyIds)],
    ['Delegation keys', keyList(p.delegationKeyIds)],
  ];
  return (
    <section className="space-y-3 rounded-md border p-4" data-testid={`integrations-peer-${p.id}`} aria-label={`Peer ${p.id}`}>
      <h3 className="font-medium">ClientSt0r peer <span className="font-mono">{p.id}</span></h3>
      <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[12rem_1fr]">
        {rows.map(([k, v]) => (<div key={k} className="contents"><dt className="text-muted-foreground">{k}</dt><dd className="min-w-0 break-words font-mono text-xs leading-5">{v}</dd></div>))}
      </dl>
      <Capabilities id={p.id} />
    </section>
  );
}

function Capabilities({ id }: { id: string }) {
  const { data, isLoading, isError } = useQuery({
    queryKey: ['integration-peer-caps', id],
    queryFn: () => integrationsApi.capabilities(id).then((r) => r.data.data as PeerCapsView),
    retry: false, staleTime: 60_000,
  });
  return (
    <div className="space-y-1.5" data-testid="integrations-caps">
      <p className="font-medium">What it offers</p>
      {isLoading && <p className="text-muted-foreground">Asking the peer…</p>}
      {isError && <p className="text-status-critical">The capabilities could not be read.</p>}
      {data && <Health caps={data} />}
      {data && !data.ok && (
        <div className="space-y-1" data-testid="integrations-caps-failed">
          <p className="text-muted-foreground">{capsReason(data.code)}</p>
        </div>
      )}
      {data && data.ok && (
        (data.tasks.length + data.features.length === 0)
          ? <p className="text-muted-foreground" data-testid="integrations-caps-none">It answered, and offers nothing this server can use yet.</p>
          : (
            <ul className="space-y-1" data-testid="integrations-caps-list">
              {data.tasks.map((t) => (<li key={`t:${t.task}`}><span className="font-mono text-xs">{t.task}</span> <span className="text-muted-foreground">({t.profiles.join(', ')}): {offeredLine(t.task)}</span></li>))}
              {data.features.map((f) => (<li key={`f:${f}`}><span className="font-mono text-xs">{f}</span> <span className="text-muted-foreground">: {offeredLine(f)}</span></li>))}
            </ul>
          )
      )}
    </div>
  );
}

/**
 * 0.173: one badge per connection in the shared vocabulary (CX-4), with the
 * time the answer was read. An old or timeless answer is "Status unknown".
 */
function Health({ caps }: { caps: PeerCapsView }) {
  // Until the clock is known (hydration) the answer's age is not, so it reads
  // as unknown (0.198.2).
  const now = useNow();
  const h = connectionHealth(caps, now ?? Infinity);
  return (
    <p className="flex flex-wrap items-center gap-2" data-testid="integrations-health">
      <StatusBadge tone={h.tone} label={h.label} />
      <span className="text-muted-foreground">{h.asOf ? `as of ${new Date(h.asOf).toLocaleString()}` : 'not checked yet'}</span>
    </p>
  );
}

function Mappings({ o }: { o: IntegrationOverview }) {
  return (
    <div className="space-y-4" data-testid="integrations-mappings">
      <p className="text-muted-foreground">
        A mapping says which ClientSt0r organization is which customer, and which of its technicians is which Rem0te user. It grants nothing on its own: the user still needs access to that customer. Mappings change through the admin API (the integration guide, step 4), with a fresh sign-in, and are audited.
      </p>
      <div className="space-y-1.5">
        <p className="font-medium">Organizations ({o.organizations.length}{o.more ? '+' : ''})</p>
        {o.organizations.length === 0 ? <p className="text-muted-foreground" data-testid="integrations-orgs-none">No customer is mapped yet, so nothing from the peer reaches any customer.</p> : (
          <ScrollRegion label="Organization mappings" className="overflow-x-auto">
            <table className="w-full text-left text-sm" data-testid="integrations-orgs">
              <thead className="text-muted-foreground"><tr><th className="py-1 pr-4 font-medium">Peer</th><th className="py-1 pr-4 font-medium">Their organization</th><th className="py-1 pr-4 font-medium">Customer</th><th className="py-1 font-medium">Since</th></tr></thead>
              <tbody>
                {o.organizations.map((m) => (
                  <tr key={m.id} className="border-t">
                    <td className="py-1 pr-4 font-mono text-xs">{m.peerId}{!m.knownPeer && <> <StatusBadge tone="unknown" label="Not in the peers file" /></>}</td>
                    <td className="py-1 pr-4 font-mono text-xs">{m.externalOrgId}</td>
                    <td className="py-1 pr-4"><Link href={`/businesses/${m.customerId}`} className="underline-offset-2 hover:underline">{m.businessName ?? m.customerId}</Link></td>
                    <td className="py-1">{when(m.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
      </div>
      <div className="space-y-1.5">
        <p className="font-medium">Technicians ({o.technicians.length}{o.more ? '+' : ''})</p>
        {o.technicians.length === 0 ? <p className="text-muted-foreground">No technician is mapped.</p> : (
          <ScrollRegion label="Technician mappings" className="overflow-x-auto">
            <table className="w-full text-left text-sm" data-testid="integrations-techs">
              <thead className="text-muted-foreground"><tr><th className="py-1 pr-4 font-medium">Peer</th><th className="py-1 pr-4 font-medium">Their organization</th><th className="py-1 pr-4 font-medium">Their technician</th><th className="py-1 pr-4 font-medium">Rem0te user</th><th className="py-1 font-medium">Since</th></tr></thead>
              <tbody>
                {o.technicians.map((m) => (
                  <tr key={m.id} className="border-t">
                    <td className="py-1 pr-4 font-mono text-xs">{m.peerId}</td>
                    <td className="py-1 pr-4 font-mono text-xs">{m.externalOrgId}</td>
                    <td className="py-1 pr-4 font-mono text-xs">{m.externalTechnicianId}</td>
                    <td className="py-1 pr-4">{m.userName ?? m.userId}</td>
                    <td className="py-1">{when(m.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
      </div>
    </div>
  );
}

/**
 * 0.271 (§274): Agit8or Connect. Drawn only when the server says Connect is
 * on; with it off there is no card, no banner and no button (standalone).
 */
function ConnectedApplicationsCard({ enabled }: { enabled: boolean }) {
  const status = useQuery({ queryKey: ['connect-status'], queryFn: () => connectApi.status().then((r) => r.data.data), enabled, retry: false });
  const list = useQuery({ queryKey: ['connect-list'], queryFn: () => connectApi.list().then((r) => r.data.data), enabled: enabled && status.data?.enabled === true, retry: false });
  if (!status.data?.enabled) return null;
  const n = list.data?.length ?? 0;
  const live = list.data?.filter((c) => c.state === 'active').length ?? 0;
  return (
    <Card data-testid="integrations-connect">
      <CardHeader><CardTitle className="text-sm">Connected applications (Agit8or Connect)</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p className="text-muted-foreground">Applications paired with this server over Agit8or Connect, each with its own keys and approvals. Separate from the ticket integration pairings above.</p>
        <p>{list.isLoading ? 'Loading…' : n === 0 ? 'No application is connected yet.' : `${n} connection${n === 1 ? '' : 's'}, ${live} connected.`}</p>
        <Link href="/settings/integrations/connected-applications" className="font-medium underline-offset-2 hover:underline" data-testid="integrations-connect-link">Manage connected applications</Link>
      </CardContent>
    </Card>
  );
}

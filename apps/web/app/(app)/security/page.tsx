'use client';

/**
 * Security centre (0.105, UX P1-13; directive §21). One page over five reads
 * that already exist; it adds no route and changes nothing. Each read is its
 * own query, so one that fails leaves only its own sections Unknown. What the
 * portal enforces and what each device enforces are drawn apart. Every state
 * is decided in `lib/security-centre.ts` from what the server sent.
 */
import Link from 'next/link';
import { useQuery, type UseQueryResult } from '@tanstack/react-query';
import { Monitor, Server, ShieldCheck } from 'lucide-react';
import { agentSigningApi, auditIntegrityApi, containmentApi, msaApi, securityApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import {
  centreSummary, securityCentre,
  type AgentsIn, type ContainmentIn, type Enforcer, type IntegrityIn, type MsaIn, type PostureIn, type Read, type Section, type SectionState,
} from '@/lib/security-centre';
import { PageHeader } from '@/components/common/page-header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge, type Tone } from '@/components/common/status-badge';

const data = <T,>(p: Promise<{ data?: { data?: T } }>) => p.then((r) => r.data?.data as T);
const asRead = <T,>(q: UseQueryResult<T>): Read<T> => (q.isError ? { error: true } : q.data === undefined ? { loading: true } : { data: q.data });

const STATE: Record<SectionState, { tone: Tone; label: string }> = {
  ok: { tone: 'success', label: 'OK' },
  attention: { tone: 'warning', label: 'Needs attention' },
  critical: { tone: 'critical', label: 'Failing' },
  info: { tone: 'info', label: 'For information' },
  unknown: { tone: 'unknown', label: 'Unknown' },
  checking: { tone: 'pending', label: 'Checking' },
};

const SIDE: Record<Enforcer, { title: string; description: string; Icon: typeof Server }> = {
  portal: {
    title: 'Enforced by this server',
    description: 'The portal applies these to every request. They hold for every device, whatever agent it runs.',
    Icon: Server,
  },
  endpoint: {
    title: 'Enforced on each device',
    description: 'A device applies these to itself, so they hold even if this server were wrong. Only devices running the signed agent do.',
    Icon: Monitor,
  },
};

function SectionCard({ s }: { s: Section }) {
  const st = STATE[s.state];
  return (
    <li className="rounded-md border p-3" data-testid={`security-section-${s.id}`} data-state={s.state} data-enforced-by={s.enforcedBy}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-medium">{s.title}</span>
        <StatusBadge tone={st.tone} label={st.label} />
      </div>
      <p className="mt-1 text-sm text-muted-foreground">{s.summary}</p>
      {s.lines.length > 0 && (
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted-foreground">
          {s.lines.map((l, i) => <li key={i} className="break-words">{l}</li>)}
        </ul>
      )}
      <Link href={s.link} className="mt-2 inline-block text-sm text-primary underline-offset-2 hover:underline">{s.linkLabel}</Link>
    </li>
  );
}

export default function SecurityCentrePage() {
  const { isPlatformAdmin } = usePermissions();
  const on = !!isPlatformAdmin;
  const opts = { enabled: on, staleTime: 60_000, retry: 1 } as const;
  const posture = useQuery({ queryKey: ['security-posture'], queryFn: () => data<PostureIn>(securityApi.getPosture()), ...opts });
  const integrity = useQuery({ queryKey: ['audit-integrity'], queryFn: () => data<IntegrityIn>(auditIntegrityApi.get()), ...opts });
  const containment = useQuery({ queryKey: ['containment'], queryFn: () => data<ContainmentIn>(containmentApi.state()), ...opts });
  const agents = useQuery({ queryKey: ['agent-signing-overview'], queryFn: () => data<AgentsIn>(agentSigningApi.overview()), ...opts });
  const msa = useQuery({ queryKey: ['msa-readiness-fleet'], queryFn: () => data<MsaIn>(msaApi.fleet()), ...opts });

  if (!on) {
    return (
      <div className="space-y-4 p-4 md:p-6">
        <PageHeader title="Security centre" description="This server's protections in one place." />
        <p className="text-sm text-muted-foreground">The security centre is a Platform Admin&apos;s. Business Owners see their own protections under Security features.</p>
      </div>
    );
  }

  const sections = securityCentre({ posture: asRead(posture), integrity: asRead(integrity), containment: asRead(containment), agents: asRead(agents), msa: asRead(msa) });
  const sum = centreSummary(sections);
  const headline = sum.checking ? 'Checking…'
    : sum.critical + sum.attention + sum.unknown === 0 ? 'Nothing needs attention.'
    : [sum.critical && `${sum.critical} failing`, sum.attention && `${sum.attention} need attention`, sum.unknown && `${sum.unknown} unknown`].filter(Boolean).join(' · ');

  return (
    <div className="space-y-4 p-4 md:p-6">
      <PageHeader title="Security centre" description="This server's protections in one place, read from the pages that manage them. Nothing here changes a setting." />
      <p className="flex items-center gap-2 text-sm" data-testid="security-headline">
        <ShieldCheck className="h-4 w-4 text-muted-foreground" aria-hidden="true" />{headline}
      </p>
      <div className="grid gap-4 lg:grid-cols-2">
        {(['portal', 'endpoint'] as const).map((side) => {
          const { title, description, Icon } = SIDE[side];
          return (
            <Card key={side} data-testid={`security-side-${side}`}>
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-sm"><Icon className="h-4 w-4" aria-hidden="true" />{title}</CardTitle>
                <p className="text-sm text-muted-foreground">{description}</p>
              </CardHeader>
              <CardContent>
                <ul className="space-y-3">
                  {sections.filter((s) => s.enforcedBy === side).map((s) => <SectionCard key={s.id} s={s} />)}
                </ul>
              </CardContent>
            </Card>
          );
        })}
      </div>
      <p className="text-xs text-muted-foreground">
        A page that works is not proof a protection is production-ready: see <Link href="/docs/readiness" className="underline">Readiness</Link>.
        Unknown is never counted as a pass.
      </p>
    </div>
  );
}

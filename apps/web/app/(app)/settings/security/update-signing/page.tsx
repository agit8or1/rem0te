'use client';
import { agentVersionTitle, shownAgentVersion, type AgentVersionView } from '@/lib/agent-version';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, ArrowLeft, CheckCircle2, ShieldCheck } from 'lucide-react';
import { updateTrustApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { apiError } from '@/components/security-controls/shared';
import { useAsks } from '@/lib/confirm-policy';

/**
 * Administration → Update signing (v0.24).
 *
 * Read-mostly. The repository is signed offline with rem0te-release; this
 * portal only mirrors it, so everything under "Repository" is what the portal
 * is serving, not something it vouches for — the agents verify. The one
 * control is portal migration: turning it off applies at once, turning it on
 * goes to an independent reviewer (Technician Access → Reviews). From 0.202
 * (§194) Legacy allowed is retired: it is not offered, and the API refuses it.
 */

type Role = { version: number; expires: string };
type Agent = {
  id: string; hostname: string | null; business: { id: string; name: string } | null; agentVersion: string | null; versionView?: AgentVersionView;
  channel: string; trustRootVersion: number | null; targetsVersion: number | null; reportedAt: string | null; lastSeenAt: string | null; online: boolean;
};
type Status = {
  mirror: {
    configured: boolean; reason?: string; warnings: string[];
    roles?: { root: Role & { threshold: number; keys: number }; targets: Role; snapshot: Role; timestamp: Role };
    targets?: { name: string; length: number; sha256: string; custom?: Record<string, unknown> }[];
  };
  mode: 'legacy_allowed' | 'signed_only';
  legacyPortalMigration: boolean;
  /** 0.193: `unsigned` = nobody chose and there is no signed repository, so the legacy path is the only one. */
  modeSource?: 'chosen' | 'unsigned';
  /** 0.202 (§194): a stored Legacy allowed was retired to signed only. */
  legacyRetired?: boolean;
  /** 0.202: standard agents left to migrate (Windows, not archived). */
  standardAgents?: number;
  inventory: { counts: { signed: number; legacy: number; signedBehindRoot: number }; currentRootVersion: number | null; legacy: Agent[]; behindRoot: Agent[] };
};

const fmt = (d: string | null | undefined) => (d ? new Date(d).toLocaleString() : '—');
const left = (d: string) => {
  const h = (new Date(d).getTime() - Date.now()) / 3600_000;
  if (h <= 0) return 'expired';
  return h < 48 ? `${Math.round(h)} h` : `${Math.round(h / 24)} d`;
};
const kb = (n: number) => (n > 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);

export default function UpdateSigningPage() {
  const { user } = usePermissions();
  const qc = useQueryClient();
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const { data, isLoading, error } = useQuery<Status>({
    queryKey: ['update-trust'],
    queryFn: () => updateTrustApi.get().then((r) => r.data.data),
    enabled: !!user?.isPlatformAdmin,
    retry: false,
  });
  const setMode = useMutation({
    mutationFn: (v: { mode: Status['mode']; legacyPortalMigration: boolean }) => updateTrustApi.setMode(v.mode, v.legacyPortalMigration).then((r) => r.data.data),
    onSuccess: (r: { pendingReview?: boolean }) => {
      setNotice(r?.pendingReview
        ? { ok: true, text: 'This loosens update trust, so it was sent to an independent reviewer (Technician Access → Reviews). Nothing has changed yet.' }
        : { ok: true, text: 'Applied.' });
      qc.invalidateQueries({ queryKey: ['update-trust'] });
    },
    onError: (e) => setNotice({ ok: false, text: apiError(e).message }),
  });
  const askMigrate = useAsks('agent.migrate');

  if (!user?.isPlatformAdmin) {
    return <div className="p-6 text-sm text-muted-foreground">Update signing is managed by Platform Admins.</div>;
  }

  const m = data?.mirror;
  const inv = data?.inventory;
  return (
    <div className="max-w-5xl space-y-4 p-4 md:p-6">
      <Link href="/settings" className="inline-flex items-center text-sm text-muted-foreground hover:underline">
        <ArrowLeft className="mr-1 h-4 w-4" />Settings
      </Link>
      <PageHeader title="Update signing" description="What agents verify before they run anything, and how legacy agents are contained." />
      <p className="text-sm" data-testid="update-signing-full-agent">
        Setting signing up, publishing, and moving devices to the signed agent (automatically, canary first) are shown step by step on{' '}
        <Link className="underline" href="/endpoints/full-agent">Devices → Full agent</Link>.
      </p>
      {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
      {error && <p className="text-sm text-destructive">{apiError(error).message}</p>}
      {notice && (
        <div className={`rounded-md border p-3 text-sm ${notice.ok ? 'border-status-success-base/40 bg-status-success-soft text-status-success' : 'border-destructive/40 bg-destructive/10 text-status-critical'}`}>{notice.text}</div>
      )}

      {data && (
        <>
          <Card>
            <CardHeader><CardTitle className="text-sm">Repository (as served by this portal)</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm">
              {!m?.configured ? (
                <p className="text-muted-foreground">
                  Not configured: {m?.reason} Agents built with a trust root cannot install or update until a repository
                  signed with <code>rem0te-release</code> is copied here and <code>UPDATE_REPO_DIR</code> points at it. See{' '}
                  <Link className="underline" href="/docs/update-signing">Update signing</Link>.
                </p>
              ) : (
                <>
                  <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
                    {(['root', 'targets', 'snapshot', 'timestamp'] as const).map((r) => {
                      const role = m.roles![r];
                      const exp = left(role.expires);
                      return (
                        <div key={r} className="rounded-md border p-2">
                          <div className="text-xs uppercase text-muted-foreground">{r}</div>
                          <div className="font-medium">v{role.version}{r === 'root' ? ` · ${m.roles!.root.threshold} of ${m.roles!.root.keys}` : ''}</div>
                          <div className={`text-xs ${exp === 'expired' || exp.endsWith(' h') ? 'text-destructive' : 'text-muted-foreground'}`}>expires in {exp}</div>
                        </div>
                      );
                    })}
                  </div>
                  {m.warnings.length > 0 && (
                    <ul className="space-y-1">
                      {m.warnings.map((w) => (
                        <li key={w} className="flex items-start gap-2 text-status-warning"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />{w}</li>
                      ))}
                    </ul>
                  )}
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs">
                      <thead className="text-left text-muted-foreground"><tr><th className="py-1 pr-3">Target</th><th className="pr-3">Size</th><th>SHA-256</th></tr></thead>
                      <tbody>
                        {m.targets!.map((t) => (
                          <tr key={t.name} className="border-t"><td className="py-1 pr-3 font-mono">{t.name}</td><td className="pr-3">{kb(t.length)}</td><td className="font-mono">{t.sha256.slice(0, 16)}…</td></tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    This portal holds no signing key. These values are read from the files it serves and are not verified here — each agent verifies them against the root compiled into it.
                  </p>
                </>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle className="text-sm">Legacy update path</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm">
              <p className="text-muted-foreground">
                A standard (legacy) agent cannot verify anything the portal sends, so from 0.202 it is <strong>read-only until it is
                migrated</strong>: it keeps reporting (check-ins, inventory, monitoring), and the portal hands it no update, reinstall,
                password rotation or anything else that runs code or changes the device. The one exception is its move to the signed
                agent. <em>Legacy allowed</em> is retired and cannot be chosen. Allowing portal-mediated migration is reviewed by a
                second person.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <span>Mode:</span>
                <Badge variant={data.mode === 'signed_only' ? 'default' : 'secondary'} data-testid="update-trust-mode">
                  {data.mode === 'signed_only' ? 'Signed only' : data.modeSource === 'unsigned' ? 'Unsigned: no signing configured' : 'Legacy allowed'}
                </Badge>
                {data.mode === 'signed_only' && <Badge variant="outline">Portal migration {data.legacyPortalMigration ? 'on' : 'off'}</Badge>}
                {data.legacyRetired && <Badge variant="outline" data-testid="legacy-retired">Legacy allowed retired</Badge>}
              </div>
              {data.legacyRetired && (
                <p className="text-sm text-muted-foreground" data-testid="legacy-retired-note">
                  This server was in <em>Legacy allowed</em>. On upgrade it was moved to signed only (recorded in the audit log), and
                  standard agents became read-only. Upgrading one to the full agent from its page, and the automatic migration, still work.
                </p>
              )}
              {data.mode === 'legacy_allowed' && (
                <p className="flex items-start gap-1.5 text-sm text-status-warning" role="note" data-testid="legacy-trust-warning">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>
                    {data.modeSource === 'unsigned'
                      ? 'This server has no signed update repository, so it installs no Windows agent: new devices get only the signed agent, never the standard one (0.208). Standard agents already installed still report, but nothing can be added, updated or migrated from here until signed releases are set up (docs/update-signing.md); signed only then becomes the default.'
                      : 'Legacy allowed is set on this test database. It cannot be chosen in the console or through the API.'}
                  </span>
                </p>
              )}
              {data.mode === 'signed_only' && (
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="outline" disabled={setMode.isPending} onClick={() => setMode.mutate({ mode: 'signed_only', legacyPortalMigration: !data.legacyPortalMigration })}>
                    {data.legacyPortalMigration ? 'Turn portal migration off' : 'Allow portal migration (reviewed)'}
                  </Button>
                </div>
              )}
              {data.mode === 'legacy_allowed' && data.modeSource !== 'unsigned' && m?.configured && (
                <Button size="sm" disabled={setMode.isPending} onClick={() => setMode.mutate({ mode: 'signed_only', legacyPortalMigration: false })}>
                  <ShieldCheck className="mr-2 h-4 w-4" />Switch to signed only
                </Button>
              )}
              {!m?.configured && data.mode === 'legacy_allowed' && <p className="text-xs text-muted-foreground">Signed only needs a configured repository.</p>}
            </CardContent>
          </Card>

          <Card>
            <CardHeader><CardTitle className="text-sm">Windows agents</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="flex flex-wrap gap-4">
                <span className="flex items-center gap-1"><CheckCircle2 className="h-4 w-4 text-status-success" />{inv?.counts.signed ?? 0} signed</span>
                <span className="flex items-center gap-1" data-testid="standard-agents-left"><AlertTriangle className="h-4 w-4 text-status-warning" />{inv?.counts.legacy ?? 0} standard, read-only until migrated</span>
                {!!inv?.counts.signedBehindRoot && <span>{inv.counts.signedBehindRoot} signed but behind root v{inv.currentRootVersion}</span>}
              </div>
              <p className="text-xs text-muted-foreground">
                Self-reported by each agent&apos;s heartbeat. It decides only what the portal withholds: an agent claiming to be signed gets less from the portal, never more.
              </p>
              {(inv?.legacy.length ?? 0) > 0 && (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="text-left text-muted-foreground"><tr><th className="py-1 pr-3">Device</th><th className="pr-3">Customer</th><th className="pr-3">Agent</th><th>Last seen</th></tr></thead>
                    <tbody>
                      {inv!.legacy.map((a) => (
                        <tr key={a.id} className="border-t">
                          <td className="py-1 pr-3"><Link className="underline" href={`/endpoints/${a.id}`}>{a.hostname ?? a.id}</Link></td>
                          <td className="pr-3">{a.business?.name ?? '—'}</td>
                          <td className="pr-3" title={agentVersionTitle(a.versionView)}>{shownAgentVersion(a.versionView, a.agentVersion) ?? '—'}</td>
                          <td>{fmt(a.lastSeenAt)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <p className="text-xs text-muted-foreground">
                Migrate legacy agents with <code>rem0te-agent.exe migrate --portal &lt;host&gt;</code> from an official release, through GPO, Intune or locally. It keeps enrolment, the device secret and RustDesk settings. See{' '}
                <Link className="underline" href="/docs/update-signing">Update signing</Link>.
              </p>
              <p className="text-xs text-muted-foreground">
                Or one device at a time from the console (0.34): <strong>Upgrade to full agent</strong> at the top of a device’s page or on its Agent card, or for a
                selection on All devices. It needs {askMigrate ? 'a fresh sign-in and ' : ''}a reason, is refused in <em>Signed only</em> without portal migration (unless Legacy allowed was retired here), and is
                followed on <Link className="underline" href="/endpoints/agent-migrations">Agent migrations</Link>. From 0.37 the portal also moves them
                by itself, one canary first: see <Link className="underline" href="/endpoints/full-agent">Full agent</Link>.
              </p>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}

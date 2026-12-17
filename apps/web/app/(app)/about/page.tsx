'use client';

import { useCurrentUser } from '@/lib/auth';
import { useState, type ReactNode } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { adminApi, updateApi } from '@/lib/api-client';
import { PageHeader } from '@/components/common/page-header';
import { RustdeskUpdates } from '@/components/admin/rustdesk-updates';
import { RustdeskServerUpdate } from '@/components/admin/rustdesk-server-update';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import {
  Shield, Server, Package, Cpu, HardDrive, MemoryStick,
  ExternalLink, CheckCircle2, XCircle, RefreshCw, ArrowUpCircle,
  GitBranch, Loader2, Dog, ScanSearch, PackageSearch, CodeXml, KeyRound,
  FlaskConical, Gauge, ClipboardList, Bot, type LucideIcon,
} from 'lucide-react';

function bytes(n: number) {
  if (!n) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(n) / Math.log(1024));
  return `${(n / Math.pow(1024, i)).toFixed(1)} ${units[i]}`;
}

function uptime(seconds: number) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return [d && `${d}d`, h && `${h}h`, `${m}m`].filter(Boolean).join(' ');
}

interface ServiceStatus { name: string; unit: string; status: string; pid?: number; }
interface StatusData {
  platform?: string; nodeVersion?: string; uptime?: number;
  cpu?: { count: number; loadAvg: [number, number, number] };
  memory?: { total: number; used: number; free: number; percent: number };
  disk?: { total: number; used: number; free: number; percent: number };
  services?: ServiceStatus[];
}
type ChannelState = 'newer_published' | 'current' | 'github_behind' | 'github_unreadable' | 'unknown';
interface UpdateInfo {
  currentVersion: string; latestVersion: string | null; hasUpdate: boolean;
  releaseUrl: string | null; releaseNotes: string | null; publishedAt: string | null;
  channel: { state: ChannelState; panel: string; github: string | null; signed: string | null; message: string };
  upgrade: { docs: string; docsUrl: string };
}
interface Versions {
  panel: { version: string; codename: string | null; releaseDate: string | null; commit: string | null };
  installer: {
    server: { version: string; commit: string | null; installedAt: string } | null;
    windows: { sha256: string; publishedWith: string | null } | null;
  };
  agent: { signedRepository: boolean; version: string | null; sha256: string | null };
}
interface ChangelogEntry { version: string; notes: string; publishedAt: string; }

// 0.163 (§154): the check is read-only and says what it knows in words.
// "Up to date" only when it is; a GitHub behind the code is said to be behind.
const CHANNEL: Record<ChannelState, { tone: Tone; label: string }> = {
  newer_published: { tone: 'info', label: 'Newer release published' },
  current: { tone: 'success', label: 'Up to date' },
  github_behind: { tone: 'warning', label: 'GitHub is behind this panel' },
  github_unreadable: { tone: 'unknown', label: 'GitHub not read' },
  unknown: { tone: 'unknown', label: 'Unknown' },
};

const short = (sha: string | null | undefined) => (sha ? sha.slice(0, 12) : null);

// ─── Versions ────────────────────────────────────────────────────────────────

function VersionsPanel({ isPlatformAdmin }: { isPlatformAdmin: boolean }) {
  const { data, isError } = useQuery({
    queryKey: ['update-versions'],
    queryFn: () => updateApi.versions().then((r) => r.data?.data as Versions),
    enabled: isPlatformAdmin,
  });
  if (!isPlatformAdmin) return null;
  const row = (label: string, value: ReactNode, detail?: ReactNode) => (
    <div className="grid grid-cols-[10rem_1fr] gap-2 py-2 text-sm">
      <span className="text-muted-foreground">{label}</span>
      <div className="space-y-0.5">
        <div className="font-mono text-xs">{value}</div>
        {detail && <p className="text-xs text-muted-foreground">{detail}</p>}
      </div>
    </div>
  );
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm flex items-center gap-2">
          <Package className="h-4 w-4" />
          Versions
        </CardTitle>
      </CardHeader>
      <CardContent className="divide-y" data-testid="update-versions">
        {isError ? <p className="text-sm text-muted-foreground">The versions could not be read.</p> : !data ? <p className="text-sm text-muted-foreground">Loading…</p> : (
          <>
            {row('Panel', <>v{data.panel.version}{data.panel.codename && <span className="text-muted-foreground"> · {data.panel.codename}</span>}</>,
              <>From version.json{data.panel.commit && data.panel.commit !== 'unknown' ? <>, build {short(data.panel.commit)}</> : null}.</>)}
            {row('Server installer',
              data.installer.server ? <>v{data.installer.server.version}</> : 'Not recorded',
              data.installer.server
                ? <>deploy/scripts/install.sh last ran {new Date(data.installer.server.installedAt).toLocaleString()}{data.installer.server.commit ? <> from {short(data.installer.server.commit)}</> : null}. A hand upgrade moves the panel, not this.</>
                : <>install.sh records its version from 0.163. A server installed earlier, or upgraded only by hand, has no record.</>)}
            {row('Windows installer',
              data.installer.windows ? <>sha256 {short(data.installer.windows.sha256)}</> : 'Not published here',
              data.installer.windows
                ? <>The signed install.ps1, published with {data.installer.windows.publishedWith ? `v${data.installer.windows.publishedWith}` : 'an unlabelled release'}.</>
                : data.agent.signedRepository ? 'The signed repository has no windows/install.ps1 target.' : 'No signed update repository is configured (UPDATE_REPO_DIR).')}
            {row('Agent',
              data.agent.version ? <>v{data.agent.version}</> : data.agent.sha256 ? 'Unlabelled build' : 'Not published here',
              data.agent.sha256
                ? <>The signed agent the isolated signing process published, sha256 {short(data.agent.sha256)}. Each device&apos;s own agent is on its Agent card.</>
                : data.agent.signedRepository ? 'The signed repository has no agent target.' : 'No signed update repository is configured (UPDATE_REPO_DIR).')}
          </>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Update Panel ─────────────────────────────────────────────────────────────

function UpdatePanel({ isPlatformAdmin }: { isPlatformAdmin: boolean }) {
  const [checking, setChecking] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [failed, setFailed] = useState(false);

  async function checkForUpdate() {
    setChecking(true);
    setUpdateInfo(null);
    setFailed(false);
    try {
      const res = await updateApi.check();
      setUpdateInfo(res.data?.data as UpdateInfo);
    } catch {
      setFailed(true);
    } finally {
      setChecking(false);
    }
  }

  if (!isPlatformAdmin) return null;
  const state = updateInfo ? CHANNEL[updateInfo.channel.state] : null;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm flex items-center gap-2">
          <ArrowUpCircle className="h-4 w-4" />
          Release check
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between gap-4">
          <div className="text-sm flex flex-wrap items-center gap-2">
            <span className="text-muted-foreground">Compares this panel with GitHub&apos;s latest release and the signed release record.</span>
            {state && <StatusBadge tone={state.tone} label={state.label} />}
            {failed && <StatusBadge tone="unknown" label="Check failed" />}
          </div>
          <Button variant="outline" size="sm" onClick={checkForUpdate} disabled={checking}>
            {checking
              ? <Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />
              : <RefreshCw className="h-3.5 w-3.5 mr-1.5" />}
            Check for update
          </Button>
        </div>

        {updateInfo && (
          <div className="space-y-2 rounded-md border p-3">
            <p className="text-sm">{updateInfo.channel.message}</p>
            <dl className="grid grid-cols-[10rem_1fr] gap-1 text-xs">
              <dt className="text-muted-foreground">This panel</dt><dd className="font-mono">v{updateInfo.channel.panel}</dd>
              <dt className="text-muted-foreground">GitHub latest release</dt><dd className="font-mono">{updateInfo.channel.github ? `v${updateInfo.channel.github}` : 'Not read'}</dd>
              <dt className="text-muted-foreground">Signed release record</dt><dd className="font-mono">{updateInfo.channel.signed ? `v${updateInfo.channel.signed}` : 'None here'}</dd>
            </dl>
            {updateInfo.hasUpdate && updateInfo.releaseUrl && (
              <a href={updateInfo.releaseUrl} target="_blank" rel="noopener noreferrer" className="text-xs underline flex items-center gap-1">
                <ExternalLink className="h-3 w-3" /> Release notes for v{updateInfo.latestVersion}
              </a>
            )}
          </div>
        )}

        {/* 0.163: the panel never upgrades itself. There is no Apply button. */}
        <p className="text-xs text-muted-foreground" data-testid="update-upgrade-path">
          The panel does not upgrade itself. Upgrade, and recover from a failed upgrade, with the documented path:{' '}
          <Link className="underline" href="/docs/updates#upgrading-the-panel">Upgrading the panel</Link>.
          How releases are cut and published: <Link className="underline" href="/docs/releases">Releases</Link>.
        </p>
      </CardContent>
    </Card>
  );
}

// ─── Changelog Panel ──────────────────────────────────────────────────────────

function ChangelogPanel({ isPlatformAdmin }: { isPlatformAdmin: boolean }) {
  const { data, isLoading } = useQuery({
    queryKey: ['changelog'],
    queryFn: () => updateApi.changelog().then((r) => r.data?.data as ChangelogEntry[]),
    enabled: isPlatformAdmin,
  });

  if (!isPlatformAdmin) return null;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm flex items-center gap-2">
          <GitBranch className="h-4 w-4" />
          Release history
        </CardTitle>
      </CardHeader>
      <CardContent>
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : !data?.length ? (
          <p className="text-sm text-muted-foreground">No releases found on GitHub yet.</p>
        ) : (
          <div className="space-y-4">
            {data.map((release) => (
              <div key={release.version} className="border-l-2 border-primary/30 pl-4 space-y-1">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-semibold text-sm">v{release.version}</span>
                  {release.publishedAt && (
                    <span className="text-xs text-muted-foreground">
                      {new Date(release.publishedAt).toLocaleDateString()}
                    </span>
                  )}
                </div>
                {release.notes && (
                  <pre className="text-xs text-muted-foreground whitespace-pre-wrap break-words">{release.notes.slice(0, 400)}</pre>
                )}
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Security & Code Quality ─────────────────────────────────────────────────

// 0.231 (the owner's directive of 2026-12-17): the practices this project can
// evidence from its repository (ENGINEERING_STANDARDS.md §13.8 and its "In
// this repository" rows). They are practices, not results: a word and an
// icon, never a status, a score or a pass. ExploitHound is left out until the
// repository holds evidence that it runs (§6).
const PRACTICES: { label: string; icon: LucideIcon }[] = [
  { label: 'Automated Security Analysis', icon: ScanSearch },
  { label: 'CVE & Dependency Monitoring', icon: PackageSearch },
  { label: 'Code Quality Reviews', icon: CodeXml },
  { label: 'Credential Protection', icon: KeyRound },
  { label: 'Regression Testing', icon: FlaskConical },
  { label: 'Performance Reviews', icon: Gauge },
  { label: 'Routine Security Audits', icon: ClipboardList },
  { label: 'AI-Assisted Code Review', icon: Bot },
];
const REPO = 'https://github.com/agit8or1/rem0te';
const SECURITY_LINKS = [
  { label: 'Security Policy', href: `${REPO}/blob/main/.github/SECURITY.md` },
  { label: 'Report a vulnerability', href: `${REPO}/security/advisories/new` },
  { label: 'GitHub repository', href: REPO },
  { label: 'View automated checks', href: `${REPO}/actions` },
];

function SecurityQualityPanel() {
  return (
    <Card data-testid="about-security-quality">
      <CardHeader>
        <CardTitle className="text-sm flex items-center gap-2">
          <Shield className="h-4 w-4" aria-hidden="true" />
          Security &amp; Code Quality
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          Security and reliability are built into our development process through routine code reviews, automated
          security analysis, vulnerability monitoring and continuous testing.
        </p>
        <ul aria-label="Development practices" className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {PRACTICES.map(({ label, icon: Icon }) => (
            <li key={label} className="flex items-center gap-2 rounded border bg-muted/30 p-2.5 text-xs">
              <Icon className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span>{label}</span>
            </li>
          ))}
        </ul>
        <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
          {SECURITY_LINKS.map(({ label, href }) => (
            <a key={label} href={href} target="_blank" rel="noopener noreferrer"
               className="flex items-center gap-1 underline hover:text-foreground">
              <ExternalLink className="h-3 w-3" aria-hidden="true" /> {label}
            </a>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

// ─── About Page ───────────────────────────────────────────────────────────────

export default function AboutPage() {
  // 0.108 (F-20): the shell's own read of /auth/me, not a second one under another key.
  const { data: meData } = useCurrentUser();
  const isPlatformAdmin = !!meData?.isPlatformAdmin;

  const { data } = useQuery({
    queryKey: ['admin-status'],
    queryFn: () => adminApi.status().then((r) => r.data?.data as StatusData | undefined),
    refetchInterval: 60_000,
  });

  // The version panel below is Platform Admin only, which left a Business
  // Owner on a page called About with no way to find out what they were
  // running. Same query as the sidebar's, deliberately — one cache entry.
  const { data: build } = useQuery({
    queryKey: ['app-version'],
    queryFn: () =>
      updateApi.appVersion().then(
        (r) => r.data?.data as { version: string; codename: string | null; releaseDate: string | null } | undefined,
      ),
    staleTime: 60 * 60 * 1000,
  });

  return (
    <div className="p-6 space-y-6 max-w-3xl">
      <PageHeader title="Updates and version" description="System information, versions, and updates" />

      {/* App identity */}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Shield className="h-4 w-4 text-primary" />
            Rem0te
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-2 gap-y-3 text-sm">
            <span className="text-muted-foreground">Version</span>
            <span className="font-mono text-xs">
              v{build?.version ?? '…'}
              {build?.codename && <span className="text-muted-foreground"> · {build.codename}</span>}
            </span>
            <span className="text-muted-foreground">Platform</span>
            <span className="font-mono text-xs">{data?.platform ?? '…'}</span>

            <span className="text-muted-foreground">Node.js</span>
            <span className="font-mono text-xs">{data?.nodeVersion ?? '…'}</span>

            <span className="text-muted-foreground">Server uptime</span>
            <span className="font-mono text-xs">{data?.uptime ? uptime(data.uptime) : '…'}</span>
          </div>

          <div className="pt-2 flex flex-wrap gap-3 text-xs text-muted-foreground">
            <a href="https://mspreboot.com" target="_blank" rel="noopener noreferrer"
               className="flex items-center gap-1 underline hover:text-foreground">
              <ExternalLink className="h-3 w-3" /> mspreboot.com
            </a>
            <a href="https://github.com/agit8or1/rem0te" target="_blank" rel="noopener noreferrer"
               className="flex items-center gap-1 underline hover:text-foreground">
              <ExternalLink className="h-3 w-3" /> GitHub
            </a>
            <a href="https://github.com/agit8or1/rem0te/discussions" target="_blank" rel="noopener noreferrer"
               className="flex items-center gap-1 underline hover:text-foreground">
              <ExternalLink className="h-3 w-3" /> Discussions
            </a>
            <a href="https://github.com/agit8or1/rem0te/issues" target="_blank" rel="noopener noreferrer"
               className="flex items-center gap-1 underline hover:text-foreground">
              <ExternalLink className="h-3 w-3" /> Issues
            </a>
            <a href="https://github.com/rustdesk/rustdesk" target="_blank" rel="noopener noreferrer"
               className="flex items-center gap-1 underline hover:text-foreground">
              <ExternalLink className="h-3 w-3" /> RustDesk
            </a>
          </div>

        </CardContent>
      </Card>

      <SecurityQualityPanel />

      {/* Versions and the release check — platform admin only */}
      <VersionsPanel isPlatformAdmin={isPlatformAdmin} />
      <UpdatePanel isPlatformAdmin={isPlatformAdmin} />

      {/* RustDesk on the managed endpoints, as distinct from Rem0te itself above. */}
      <RustdeskServerUpdate isPlatformAdmin={isPlatformAdmin} />

      <RustdeskUpdates isPlatformAdmin={isPlatformAdmin} />

      {/* System resources */}
      {data && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-xs text-muted-foreground flex items-center gap-1">
                <Cpu className="h-3 w-3" /> CPU
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1">
              <p className="text-sm font-semibold">{data.cpu ? `${data.cpu.count} core(s)` : '—'}</p>
              {data.cpu && <p className="text-xs text-muted-foreground">Load: {data.cpu.loadAvg.map((v) => v.toFixed(2)).join(' / ')}</p>}
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-xs text-muted-foreground flex items-center gap-1">
                <MemoryStick className="h-3 w-3" /> Memory
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1">
              {data.memory ? (
                <>
                  <p className="text-sm font-semibold">{data.memory.percent}% used</p>
                  <p className="text-xs text-muted-foreground">{bytes(data.memory.used)} / {bytes(data.memory.total)}</p>
                </>
              ) : <p className="text-sm text-muted-foreground">—</p>}
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-xs text-muted-foreground flex items-center gap-1">
                <HardDrive className="h-3 w-3" /> Disk (/)
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-1">
              {data.disk ? (
                <>
                  <p className="text-sm font-semibold">{data.disk.percent}% used</p>
                  <p className="text-xs text-muted-foreground">{bytes(data.disk.used)} / {bytes(data.disk.total)}</p>
                </>
              ) : <p className="text-sm text-muted-foreground">—</p>}
            </CardContent>
          </Card>
        </div>
      )}

      {/* Services */}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Server className="h-4 w-4" /> Services
          </CardTitle>
        </CardHeader>
        <CardContent>
          {data?.services ? (
            <div className="divide-y">
              {data.services.map((svc) => (
                <div key={svc.unit} className="py-2.5 flex items-center justify-between gap-4">
                  <div>
                    <p className="text-sm font-medium">{svc.name}</p>
                    <p className="text-xs text-muted-foreground font-mono">{svc.unit}</p>
                  </div>
                  <div className="flex items-center gap-2">
                    {svc.status === 'active'
                      ? <CheckCircle2 className="h-4 w-4 text-status-success" />
                      : <XCircle className="h-4 w-4 text-status-critical" />}
                    <Badge variant={svc.status === 'active' ? 'default' : 'destructive'} className="text-xs">
                      {svc.status}
                    </Badge>
                    {svc.pid && <span className="text-xs text-muted-foreground font-mono">PID {svc.pid}</span>}
                  </div>
                </div>
              ))}
            </div>
          ) : <p className="text-sm text-muted-foreground">Loading…</p>}
        </CardContent>
      </Card>

      {/* Tech stack */}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm flex items-center gap-2">
            <Package className="h-4 w-4" /> Technology stack
          </CardTitle>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
            {[
              { label: 'Frontend', value: 'Next.js 16' },
              { label: 'Backend', value: 'NestJS' },
              { label: 'Database', value: 'PostgreSQL + Prisma' },
              { label: 'Remote Desktop', value: 'RustDesk' },
              { label: 'Proxy', value: 'Caddy (HTTPS)' },
            ].map(({ label, value }) => (
              <div key={label} className="rounded border bg-muted/30 p-2.5 space-y-0.5">
                <p className="text-muted-foreground">{label}</p>
                <p className="font-medium">{value}</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Changelog */}
      <ChangelogPanel isPlatformAdmin={isPlatformAdmin} />

      {/* Luna */}
      <p className="text-center text-xs text-muted-foreground flex items-center justify-center gap-1.5">
        <Dog className="h-3.5 w-3.5" />
        Rem0te — managed by Luna 🐾 a very good German Shepherd Dog
      </p>
    </div>
  );
}

'use client';

import { useState, useRef, FormEvent } from 'react';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import Link from 'next/link';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { platformApi, supportRequestsApi } from '@/lib/api-client';
import { usePermissions, useCurrentUser } from '@/lib/auth';
import { useNavCtx } from '@/lib/navigation';
import { allPages } from '@/components/layout/nav-model';
import { ConfirmDialog } from '@/components/common/confirm-dialog';
import { PublicAddressCard } from '@/components/settings/public-address-card';
import { SnapshotScheduleCard } from '@/components/settings/snapshot-schedule-card';
import { ChatRecordingCard } from '@/components/settings/chat-recording-card';
import { ConfirmPolicyCard } from '@/components/settings/confirm-policy-card';
import { Copy, KeyRound, RefreshCw, ShieldCheck, Siren } from 'lucide-react';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Badge } from '@/components/ui/badge';
import { useToast } from '@/hooks/use-toast';
import { useRouter } from 'next/navigation';

const REQUIRED_PORTS = [
  { port: '80', proto: 'TCP', service: 'HTTP / Caddy', note: 'Web UI + API (redirects to HTTPS)' },
  { port: '443', proto: 'TCP', service: 'HTTPS / Caddy', note: 'Web UI + API (TLS)' },
  { port: '21115', proto: 'TCP', service: 'RustDesk hbbs', note: 'NAT type test' },
  { port: '21116', proto: 'TCP/UDP', service: 'RustDesk hbbs', note: 'ID registration & heartbeat' },
  { port: '21117', proto: 'TCP', service: 'RustDesk hbbr', note: 'Relay traffic' },
  { port: '21118', proto: 'TCP', service: 'RustDesk hbbs', note: 'WebSocket (browser clients)' },
  { port: '21119', proto: 'TCP', service: 'RustDesk hbbr', note: 'WebSocket relay' },
];

const ALL_TABS = ['general', 'security', 'confirm', 'monitoring', 'quick-connect', 'rustdesk', 'branding', 'network'] as const;
/** The tabs only a Platform Admin is shown: everything on them is a /platform setting. */
const ADMIN_TABS = ['rustdesk', 'branding', 'network'] as const;

export default function SettingsPage() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const router = useRouter();
  // ?tab=confirm (0.49) opens a tab directly; read after mount so the server render matches.
  // 0.198.2: through useBrowserValue, not an effect; a tab the person picks wins over it.
  const search = useLocationSearch();
  const tabInUrl = useBrowserValue(() => {
    const t = new URLSearchParams(search).get('tab');
    return t && (ALL_TABS as readonly string[]).includes(t) ? t : null;
  }, null);
  const [chosenTab, setTab] = useState<string | null>(null);
  const tab = chosenTab ?? tabInUrl ?? 'general';

  // 0.108 (F-20): the shell's own read of /auth/me, not a second one under another key.
  const { data: me } = useCurrentUser();
  // 0.112.1: the tenant and platform settings are a Platform Admin's reads; a Business Owner
  // opening Settings was sent two 403s (GET /platform/:id, GET /admin/platform-settings).
  const { isPlatformAdmin } = usePermissions();
  // 0.114 (ux.settings-owner-split): a Business Owner sees only what they can use. The platform's
  // name, download page, Quick Connect switch, security policy, RustDesk, branding and ports are a
  // Platform Admin's (every /platform and /admin/platform-settings route is); a link card shows only
  // when the menu offers that person its page.
  const ctx = useNavCtx();
  const visible = new Set(allPages(ctx).map((p) => p.href));
  const shownTab = isPlatformAdmin || !(ADMIN_TABS as readonly string[]).includes(tab) ? tab : 'general';

  const tenantId: string = me?.tenantId ?? '';

  const { data: tenant } = useQuery({
    queryKey: ['platform', tenantId], // 0.108 (F-20): the sidebar's key (brand-accent.ts), one fetch
    queryFn: () => platformApi.get(tenantId).then((r) => r.data?.data),
    enabled: !!tenantId && isPlatformAdmin,
  });

  const [name, setName] = useState('');
  const [requireMfa, setRequireMfa] = useState(false);
  const [sessionTimeout, setSessionTimeout] = useState(480);
  const [passwordMinLength, setPasswordMinLength] = useState(12);
  // 0.178 (§168): the schema's defaults (on), enforced on every password path.
  const [passwordRequireMixed, setPasswordRequireMixed] = useState(true);
  const [passwordRequireSpecial, setPasswordRequireSpecial] = useState(true);
  const [rustdeskRelayHost, setRustdeskRelayHost] = useState('');
  const [rustdeskPublicKey, setRustdeskPublicKey] = useState('');
  const [showDownloadPage, setShowDownloadPage] = useState(true);
  // Quick Connect master switch — platform level, independent of the
  // per-business switch and the per-user permission.
  const [quickConnect, setQuickConnect] = useState({
    quickConnectEnabled: false,
    quickConnectWindows: true,
    quickConnectMacos: false,
    quickConnectLinux: false,
  });

  const [branding, setBranding] = useState({
    portalTitle: '',
    logoUrl: '',
    accentColor: '#3B82F6',
    supportEmail: '',
    supportPhone: '',
    footerText: '',
  });
  const [logoUploading, setLogoUploading] = useState(false);
  const logoInputRef = useRef<HTMLInputElement>(null);

  // The form follows each read of the tenant, set during render rather than in an effect (0.198.2).
  const [seenTenant, setSeenTenant] = useState<typeof tenant>(undefined);
  if (tenant !== seenTenant) {
    setSeenTenant(tenant);
    if (tenant) {
      const t = tenant as Record<string, unknown>;
      setName((t.name as string) ?? '');
      const settings = t.settings as Record<string, unknown> | null;
      if (settings) {
        setRequireMfa((settings.requireMfa as boolean) ?? false);
        setSessionTimeout((settings.sessionTimeoutMinutes as number) ?? 480);
        setPasswordMinLength((settings.passwordMinLength as number) ?? 12);
        setPasswordRequireMixed((settings.passwordRequireMixed as boolean) ?? true);
        setPasswordRequireSpecial((settings.passwordRequireSpecial as boolean) ?? true);
        setRustdeskRelayHost((settings.rustdeskRelayHost as string) ?? '');
        setRustdeskPublicKey((settings.rustdeskPublicKey as string) ?? '');
        setShowDownloadPage((settings.showDownloadPage as boolean) ?? true);

      }
      const b = t.branding as Record<string, unknown> | null;
      if (b) {
        setBranding({
          portalTitle: (b.portalTitle as string) ?? '',
          logoUrl: (b.logoUrl as string) ?? '',
          accentColor: (b.accentColor as string) ?? '#3B82F6',
          supportEmail: (b.supportEmail as string) ?? '',
          supportPhone: (b.supportPhone as string) ?? '',
          footerText: (b.footerText as string) ?? '',
        });
      }
    }
  }

  const { data: platformSettings } = useQuery({
    queryKey: ['platform-settings'],
    queryFn: () => platformApi.getSettings().then((r) => r.data?.data),
    enabled: isPlatformAdmin,
  });

  const [seenPlatform, setSeenPlatform] = useState<typeof platformSettings>(undefined);
  if (platformSettings !== seenPlatform) {
    setSeenPlatform(platformSettings);
    if (platformSettings) {
      const p = platformSettings as Record<string, boolean>;
      setQuickConnect({
        quickConnectEnabled: !!p.quickConnectEnabled,
        quickConnectWindows: p.quickConnectWindows !== false,
        quickConnectMacos: !!p.quickConnectMacos,
        quickConnectLinux: !!p.quickConnectLinux,
      });
    }
  }

  const saveQuickConnect = useMutation({
    mutationFn: () => platformApi.saveSettings(quickConnect),
    onSuccess: () => {
      toast({ title: 'Quick Connect settings saved' });
      qc.invalidateQueries({ queryKey: ['platform-settings'] });
      qc.invalidateQueries({ queryKey: ['quick-connect'] });
    },
    onError: (e: { response?: { data?: { message?: string } } }) =>
      toast({ title: 'Could not save', description: e.response?.data?.message, variant: 'destructive' }),
  });

  const updateNameMutation = useMutation({
    mutationFn: () => platformApi.update(tenantId, { name }),
    onSuccess: () => {
      toast({ title: 'Platform name updated' });
      qc.invalidateQueries({ queryKey: ['platform', tenantId] });
    },
    onError: () => toast({ title: 'Error', variant: 'destructive' }),
  });

  const updateSettingsMutation = useMutation({
    mutationFn: (extra?: Record<string, unknown>) =>
      platformApi.updateSettings(tenantId, {
        requireMfa,
        sessionTimeoutMinutes: sessionTimeout,
        passwordMinLength,
        passwordRequireMixed,
        passwordRequireSpecial,
        rustdeskRelayHost: rustdeskRelayHost || null,
        rustdeskPublicKey: rustdeskPublicKey || null,
        showDownloadPage,
        ...extra,
      }),
    onSuccess: () => {
      toast({ title: 'Settings saved' });
      qc.invalidateQueries({ queryKey: ['platform', tenantId] });
    },
    onError: () => toast({ title: 'Error', variant: 'destructive' }),
  });

  async function handleLogoUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file || !tenantId) return;
    setLogoUploading(true);
    try {
      const res = await platformApi.uploadLogo(tenantId, file);
      const url: string = res.data?.data?.url;
      if (url) setBranding((b) => ({ ...b, logoUrl: url }));
      toast({ title: 'Logo uploaded' });
    } catch {
      toast({ title: 'Upload failed', variant: 'destructive' });
    } finally {
      setLogoUploading(false);
      if (logoInputRef.current) logoInputRef.current.value = '';
    }
  }

  const updateBrandingMutation = useMutation({
    mutationFn: () =>
      platformApi.updateBranding(tenantId, {
        portalTitle: branding.portalTitle || undefined,
        logoUrl: branding.logoUrl || null,
        accentColor: branding.accentColor || undefined,
        supportEmail: branding.supportEmail || null,
        supportPhone: branding.supportPhone || null,
        footerText: branding.footerText || null,
      }),
    onSuccess: () => {
      toast({ title: 'Branding saved' });
      qc.invalidateQueries({ queryKey: ['platform', tenantId] });
    },
    onError: () => toast({ title: 'Error', variant: 'destructive' }),
  });

  return (
    <div className="p-6 space-y-6 max-w-4xl">
      <PageHeader title="Settings" description={isPlatformAdmin ? 'Platform configuration' : 'Your settings. Platform-wide settings (RustDesk, branding, Quick Connect, sign-in policy) are a Platform Admin\'s.'} actions={<Button variant="outline" asChild><Link href="/settings/templates">Templates and presets</Link></Button>} />

      <Tabs value={shownTab} onValueChange={setTab}>
        <TabsList className="h-auto flex-wrap">
          <TabsTrigger value="general">General</TabsTrigger>
          <TabsTrigger value="security">Security pages</TabsTrigger>
          <TabsTrigger value="confirm">Confirm it is you</TabsTrigger>
          <TabsTrigger value="monitoring">Monitoring &amp; API</TabsTrigger>
          <TabsTrigger value="quick-connect">Quick Connect</TabsTrigger>
          {isPlatformAdmin && (
            <>
              <TabsTrigger value="rustdesk">RustDesk</TabsTrigger>
              <TabsTrigger value="branding">Branding</TabsTrigger>
              <TabsTrigger value="network">Network / ports</TabsTrigger>
            </>
          )}
          {/* F-13 (0.87): "Access Control" was a tab that left the page. It is Security → Access control in the menu now. */}
        </TabsList>

        <TabsContent value="general" className="mt-4 space-y-4">
          <PublicAddressCard />
          <SupportLinkCard />
          <ChatRecordingCard />

          {isPlatformAdmin && (
            <Card>
              <CardHeader><CardTitle className="text-sm">General</CardTitle></CardHeader>
              <CardContent>
                <form onSubmit={(e: FormEvent) => { e.preventDefault(); updateNameMutation.mutate(); }} className="space-y-4">
                  <div className="space-y-2">
                    <Label htmlFor="tenant-name">Platform name</Label>
                    <Input
                      id="tenant-name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      required
                    />
                  </div>
                  <Button type="submit" disabled={updateNameMutation.isPending}>
                    {updateNameMutation.isPending ? 'Saving…' : 'Save'}
                  </Button>
                </form>
              </CardContent>
            </Card>
          )}

          {isPlatformAdmin && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Download page</CardTitle></CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  The public download page (<code className="text-xs bg-muted px-1 py-0.5 rounded">/download</code>) allows
                  end users to download the RustDesk client with your server pre-configured. It is accessible without
                  logging in.
                </p>
                <div className="flex items-center gap-3">
                  <input
                    type="checkbox"
                    id="show-download"
                    checked={showDownloadPage}
                    onChange={(e) => setShowDownloadPage(e.target.checked)}
                    className="h-4 w-4"
                  />
                  <Label htmlFor="show-download">Show Download Client link in navigation</Label>
                </div>
                <Button
                  onClick={() => updateSettingsMutation.mutate({ showDownloadPage })}
                  disabled={updateSettingsMutation.isPending}
                >
                  {updateSettingsMutation.isPending ? 'Saving…' : 'Save'}
                </Button>
              </CardContent>
            </Card>
          )}

        </TabsContent>

        <TabsContent value="quick-connect" className="mt-4 space-y-4">
          {isPlatformAdmin && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Quick Connect</CardTitle></CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  Allows users to download a temporary support client and provide its ID and password
                  to an authorized Rem0te user.
                </p>
                <div className="flex items-center gap-3">
                  <input
                    type="checkbox"
                    id="qc-master"
                    className="h-4 w-4"
                    checked={quickConnect.quickConnectEnabled}
                    onChange={(e) => setQuickConnect((q) => ({ ...q, quickConnectEnabled: e.target.checked }))}
                  />
                  <Label htmlFor="qc-master">
                    Quick Connect {quickConnect.quickConnectEnabled ? 'ON' : 'OFF'} (master switch)
                  </Label>
                </div>
                <p className="rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
                  This is the master switch. With it off, Quick Connect is unavailable everywhere,
                  whatever individual customers or users are set to. With it on, each customer can
                  still be enabled or disabled separately, and each Business User additionally needs
                  the <strong>Use Quick Connect</strong> permission.
                </p>

                <div className="space-y-2">
                  <Label>Client builds to offer</Label>
                  {([
                    ['quickConnectWindows', 'Windows', 'preconfigured .exe'],
                    ['quickConnectLinux', 'Linux', 'launcher script, verified'],
                    ['quickConnectMacos', 'macOS', 'launcher script, untested on real hardware'],
                  ] as const).map(([key, label, note]) => (
                    <div key={key} className="flex items-center gap-3">
                      <input
                        type="checkbox"
                        id={key}
                        className="h-4 w-4"
                        checked={quickConnect[key]}
                        onChange={(e) => setQuickConnect((q) => ({ ...q, [key]: e.target.checked }))}
                      />
                      <Label htmlFor={key}>
                        {label} <span className="text-muted-foreground">— {note}</span>
                      </Label>
                    </div>
                  ))}
                  <p className="text-xs text-muted-foreground">
                    Every client is delivered already pointed at this server, so the person
                    downloading it never enters a relay host, ID server or key. Windows gets
                    RustDesk&apos;s own signed installer, named so RustDesk reads the config from its
                    filename. macOS and Linux get a launcher script that runs RustDesk from a
                    throwaway home directory — nothing is installed and an existing RustDesk
                    configuration on that machine is never touched.
                  </p>
                </div>

                <Button
                  onClick={() => saveQuickConnect.mutate()}
                  disabled={saveQuickConnect.isPending}
                >
                  {saveQuickConnect.isPending ? 'Saving…' : 'Save'}
                </Button>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader><CardTitle className="text-sm">Public page</CardTitle></CardHeader>
            <CardContent className="space-y-2">
              <p className="text-sm text-muted-foreground">
                Send anyone who needs help to this page. It does not expose the Rem0te console and
                does not ask them to create an account.
              </p>
              <a href="/quick" target="_blank" rel="noopener noreferrer" className="text-sm font-mono underline">
                /quick
              </a>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="monitoring" className="mt-4 space-y-4">
          {visible.has('/settings/monitoring') && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Monitoring</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-sm text-muted-foreground">
                  Monitors (offline, disk, CPU, memory, services, event log, pending restart), inherited global → customer →
                  site → device; maintenance windows; and who is notified, with escalation and tickets.
                </p>
                <Button variant="outline" onClick={() => router.push('/settings/monitoring')}>
                  <Siren className="mr-2 h-4 w-4" />Open Monitoring
                </Button>
              </CardContent>
            </Card>
          )}
          <SnapshotScheduleCard />
          {visible.has('/settings/api-keys') && (
            <Card>
              <CardHeader><CardTitle className="text-sm">API keys</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-sm text-muted-foreground">
                  Keys for the public API (/api/v1/pub/v1). Each belongs to one customer, carries only the scopes you pick,
                  and is shown once when it is created.
                </p>
                <Button variant="outline" onClick={() => router.push('/settings/api-keys')}>
                  <KeyRound className="mr-2 h-4 w-4" />Open API keys
                </Button>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        <TabsContent value="confirm" className="mt-4">
          <ConfirmPolicyCard />
        </TabsContent>

        <TabsContent value="security" className="mt-4 space-y-4">
          <p className="text-sm text-muted-foreground" data-testid="settings-security-moved">
            These pages are also in the menu&apos;s <strong className="font-medium text-foreground">Security</strong> group, with containment, the audit log and access control.
          </p>
          {visible.has('/settings/security/features') && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Security features</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-sm text-muted-foreground">
                  Read-only: every safeguard, the layer that enforces it, its default, what it needs, and — where the
                  server can observe it — the effective state. Anything it cannot observe reads Unknown.
                </p>
                <Button variant="outline" onClick={() => router.push('/settings/security/features')}>
                  <ShieldCheck className="mr-2 h-4 w-4" />Open Security features
                </Button>
              </CardContent>
            </Card>
          )}
          {visible.has('/settings/security/remote-access') && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Remote access</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-sm text-muted-foreground">
                  Whether a Connect may hand out a device&apos;s permanent RustDesk password, by server, customer or site, and what each way of
                  connecting actually enforces: consent, view-only, ending a session, blocking new ones.
                </p>
                <Button variant="outline" onClick={() => router.push('/settings/security/remote-access')}>
                  <ShieldCheck className="mr-2 h-4 w-4" />Open Remote access
                </Button>
              </CardContent>
            </Card>
          )}
          {visible.has('/settings/security/technician-access') && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Technician access</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-sm text-muted-foreground">
                  L1 / L2 / L3 presets, the platform access policy, the effective-access inspector, and the independent-review
                  queue for changes that widen trust.
                </p>
                <Button variant="outline" onClick={() => router.push('/settings/security/technician-access')}>
                  <ShieldCheck className="mr-2 h-4 w-4" />Open Technician access
                </Button>
              </CardContent>
            </Card>
          )}
          {visible.has('/settings/security/containment') && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Containment</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-sm text-muted-foreground">
                  Stop approved actions, remote connections, agent updates and integrations — for every customer or one —
                  while an incident is investigated. Also shows whether the audit log is intact.
                </p>
                <Button variant="outline" onClick={() => router.push('/settings/security/containment')}>
                  <ShieldCheck className="mr-2 h-4 w-4" />Open Containment
                </Button>
              </CardContent>
            </Card>
          )}
          {isPlatformAdmin && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Update signing</CardTitle></CardHeader>
              <CardContent className="flex flex-wrap items-center justify-between gap-3">
                <p className="max-w-xl text-sm text-muted-foreground">
                  The offline-signed update repository this portal mirrors, which agents verify what they install, and
                  whether legacy agents may still run portal-served installers.
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" onClick={() => router.push('/settings/security/update-signing')}>
                    <ShieldCheck className="mr-2 h-4 w-4" />Open Update signing
                  </Button>
                  {/* 0.37: the whole move to the signed agent, step by step. */}
                  <Button variant="outline" onClick={() => router.push('/endpoints/full-agent')} data-testid="settings-full-agent">
                    Full agent: set up and move devices
                  </Button>
                </div>
              </CardContent>
            </Card>
          )}
          {isPlatformAdmin && (
            <Card>
              <CardHeader><CardTitle className="text-sm">Security policy</CardTitle></CardHeader>
              <CardContent>
                <form
                  onSubmit={(e: FormEvent) => { e.preventDefault(); updateSettingsMutation.mutate({}); }}
                  className="space-y-4"
                >
                  <div className="flex items-center gap-3">
                    <input
                      type="checkbox"
                      id="require-mfa"
                      checked={requireMfa}
                      onChange={(e) => setRequireMfa(e.target.checked)}
                      className="h-4 w-4"
                    />
                    <Label htmlFor="require-mfa">Require MFA for all users</Label>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Someone with no authenticator app sets one up at their next sign-in, before they get in.
                  </p>
                  <div className="space-y-2">
                    <Label htmlFor="session-timeout">Session timeout (minutes)</Label>
                    <Input
                      id="session-timeout"
                      type="number"
                      min={5}
                      max={10080}
                      value={sessionTimeout}
                      onChange={(e) => setSessionTimeout(parseInt(e.target.value, 10))}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="password-min">Minimum password length</Label>
                    <Input
                      id="password-min"
                      type="number"
                      min={12}
                      max={128}
                      value={passwordMinLength}
                      onChange={(e) => setPasswordMinLength(parseInt(e.target.value, 10))}
                      aria-describedby="password-min-hint"
                    />
                    <p id="password-min-hint" className="text-xs text-muted-foreground">
                      Never below 12. Applied when anyone sets a password: changing their own, an administrator&apos;s reset and accepting an invitation. Existing passwords keep working.
                    </p>
                  </div>
                  <div className="flex items-center gap-3">
                    <input
                      type="checkbox"
                      id="password-mixed"
                      checked={passwordRequireMixed}
                      onChange={(e) => setPasswordRequireMixed(e.target.checked)}
                      className="h-4 w-4"
                    />
                    <Label htmlFor="password-mixed">Require upper- and lower-case letters</Label>
                  </div>
                  <div className="flex items-center gap-3">
                    <input
                      type="checkbox"
                      id="password-special"
                      checked={passwordRequireSpecial}
                      onChange={(e) => setPasswordRequireSpecial(e.target.checked)}
                      className="h-4 w-4"
                    />
                    <Label htmlFor="password-special">Require a character that is not a letter or a digit</Label>
                  </div>
                  <Button type="submit" disabled={updateSettingsMutation.isPending}>
                    {updateSettingsMutation.isPending ? 'Saving…' : 'Save security settings'}
                  </Button>
                </form>
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {isPlatformAdmin && (
          <TabsContent value="rustdesk" className="mt-4">
            <Card>
              <CardHeader><CardTitle className="text-sm">RustDesk Integration</CardTitle></CardHeader>
              <CardContent>
                <form
                  onSubmit={(e: FormEvent) => { e.preventDefault(); updateSettingsMutation.mutate({}); }}
                  className="space-y-4"
                >
                  <div className="space-y-2">
                    <Label htmlFor="relay-host">Relay host</Label>
                    <Input
                      id="relay-host"
                      placeholder="relay.example.com or IP address"
                      value={rustdeskRelayHost}
                      onChange={(e) => setRustdeskRelayHost(e.target.value)}
                    />
                    <p className="text-xs text-muted-foreground">
                      The hostname or IP address of this server (used by RustDesk clients to connect).
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="public-key">Public key</Label>
                    <Input
                      id="public-key"
                      placeholder="Base64-encoded public key from /var/lib/rustdesk-server/id_ed25519.pub"
                      value={rustdeskPublicKey}
                      onChange={(e) => setRustdeskPublicKey(e.target.value)}
                    />
                  </div>
                  <Button type="submit" disabled={updateSettingsMutation.isPending}>
                    {updateSettingsMutation.isPending ? 'Saving…' : 'Save RustDesk settings'}
                  </Button>
                </form>
              </CardContent>
            </Card>
          </TabsContent>
        )}

        {isPlatformAdmin && (
          <TabsContent value="branding" className="mt-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <Card>
                <CardHeader><CardTitle className="text-sm">Brand settings</CardTitle></CardHeader>
                <CardContent>
                  <form
                    onSubmit={(e: FormEvent) => { e.preventDefault(); updateBrandingMutation.mutate(); }}
                    className="space-y-4"
                  >
                    <div className="space-y-2">
                      <Label htmlFor="portal-title">Portal title</Label>
                      <Input
                        id="portal-title"
                        value={branding.portalTitle}
                        onChange={(e) => setBranding((b) => ({ ...b, portalTitle: e.target.value }))}
                        placeholder="My Support Portal"
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Logo</Label>
                      <div className="flex items-center gap-3">
                        {branding.logoUrl && (
                          <img
                            src={branding.logoUrl}
                            alt="Current logo"
                            className="h-10 w-auto max-w-[80px] object-contain rounded border bg-muted p-1"
                            onError={(e) => { (e.target as HTMLImageElement).style.display = 'none'; }}
                          />
                        )}
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={logoUploading}
                          onClick={() => logoInputRef.current?.click()}
                        >
                          {logoUploading ? 'Uploading…' : branding.logoUrl ? 'Replace logo' : 'Upload logo'}
                        </Button>
                        {branding.logoUrl && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="text-muted-foreground"
                            onClick={() => setBranding((b) => ({ ...b, logoUrl: '' }))}
                          >
                            Remove
                          </Button>
                        )}
                      </div>
                      <input
                        ref={logoInputRef}
                        type="file"
                        accept="image/jpeg,image/png,image/gif,image/webp,image/svg+xml"
                        className="hidden"
                        onChange={handleLogoUpload}
                      />
                      <p className="text-xs text-muted-foreground">JPEG, PNG, GIF, WebP or SVG — max 2 MB. Will be resized as needed.</p>
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="accent-color">Accent color</Label>
                      <div className="flex gap-2">
                        <input
                          type="color"
                          value={branding.accentColor}
                          onChange={(e) => setBranding((b) => ({ ...b, accentColor: e.target.value }))}
                          className="h-10 w-12 rounded border cursor-pointer"
                        />
                        <Input
                          value={branding.accentColor}
                          onChange={(e) => setBranding((b) => ({ ...b, accentColor: e.target.value }))}
                          placeholder="#3B82F6"
                          maxLength={7}
                        />
                      </div>
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="support-email">Support email</Label>
                      <Input
                        id="support-email"
                        type="email"
                        value={branding.supportEmail}
                        onChange={(e) => setBranding((b) => ({ ...b, supportEmail: e.target.value }))}
                        placeholder="support@example.com"
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="support-phone">Support phone</Label>
                      <Input
                        id="support-phone"
                        value={branding.supportPhone}
                        onChange={(e) => setBranding((b) => ({ ...b, supportPhone: e.target.value }))}
                        placeholder="+1-555-0100"
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="footer-text">Footer text</Label>
                      <Input
                        id="footer-text"
                        value={branding.footerText}
                        onChange={(e) => setBranding((b) => ({ ...b, footerText: e.target.value }))}
                        placeholder="© 2025 My MSP. All rights reserved."
                      />
                    </div>
                    <Button type="submit" disabled={updateBrandingMutation.isPending}>
                      {updateBrandingMutation.isPending ? 'Saving…' : 'Save branding'}
                    </Button>
                  </form>
                </CardContent>
              </Card>

              <Card>
                <CardHeader><CardTitle className="text-sm">Preview</CardTitle></CardHeader>
                <CardContent>
                  <div className="rounded-lg border overflow-hidden">
                    <div
                      className="px-4 py-3 flex items-center gap-3"
                      style={{ backgroundColor: branding.accentColor }}
                    >
                      {branding.logoUrl && (
                        <img
                          src={branding.logoUrl}
                          alt="Logo"
                          className="h-8 w-auto object-contain"
                          onError={(e) => { (e.target as HTMLImageElement).style.display = 'none'; }}
                        />
                      )}
                      <span className="text-white font-semibold text-sm">
                        {branding.portalTitle || 'Support portal'}
                      </span>
                    </div>
                    <div className="p-4 bg-background">
                      <p className="text-sm text-muted-foreground">Portal content preview</p>
                      {branding.supportEmail && (
                        <p className="text-xs text-muted-foreground mt-2">
                          Support: {branding.supportEmail}
                        </p>
                      )}
                    </div>
                    {branding.footerText && (
                      <div className="px-4 py-2 bg-muted text-xs text-muted-foreground border-t">
                        {branding.footerText}
                      </div>
                    )}
                  </div>
                </CardContent>
              </Card>
            </div>
          </TabsContent>
        )}

        {isPlatformAdmin && (
          <TabsContent value="network" className="mt-4 space-y-4">
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">Required open ports</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <p className="text-sm text-muted-foreground">
                  The following ports must be open on your server&apos;s firewall / security group for Rem0te
                  to function correctly.
                </p>
                <div className="overflow-auto rounded-lg border">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b bg-muted/50">
                        <th className="px-4 py-2 text-left font-medium text-muted-foreground">Port</th>
                        <th className="px-4 py-2 text-left font-medium text-muted-foreground">Protocol</th>
                        <th className="px-4 py-2 text-left font-medium text-muted-foreground">Service</th>
                        <th className="px-4 py-2 text-left font-medium text-muted-foreground">Purpose</th>
                      </tr>
                    </thead>
                    <tbody>
                      {REQUIRED_PORTS.map((row) => (
                        <tr key={`${row.port}-${row.proto}`} className="border-b last:border-0">
                          <td className="px-4 py-3">
                            <code className="font-mono font-semibold">{row.port}</code>
                          </td>
                          <td className="px-4 py-3">
                            <Badge variant="secondary" className="text-xs font-mono">{row.proto}</Badge>
                          </td>
                          <td className="px-4 py-3 font-medium">{row.service}</td>
                          <td className="px-4 py-3 text-muted-foreground">{row.note}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="text-xs text-muted-foreground">
                  Ports 80 and 443 are handled by Caddy. RustDesk ports (21115–21119) are handled by the
                  hbbs/hbbr services installed on this server.
                </p>
              </CardContent>
            </Card>
          </TabsContent>
        )}

      </Tabs>
    </div>
  );
}

// ─── Customer support link ───────────────────────────────────────────────────

/**
 * A Business Owner's public intake link (/support/<slug>). Shown only in the
 * person's own business: never through a technician assignment, and not for
 * a Platform Admin with no business, since the API refuses both.
 */
function SupportLinkCard() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { user, isBusinessOwner, technician, businessId } = usePermissions();
  const [confirmRegen, setConfirmRegen] = useState(false);
  const show = !!user && isBusinessOwner && !technician && !!businessId;

  const { data: intake, isLoading, isError } = useQuery<{
    businessId: string; businessName: string; enabled: boolean; slug: string | null; url: string | null;
  }>({
    queryKey: ['support-intake', businessId],
    queryFn: () => supportRequestsApi.getIntake().then((r) => r.data?.data),
    enabled: show,
    retry: false,
  });

  const save = useMutation({
    mutationFn: (v: { enabled: boolean; regenerate: boolean }) => supportRequestsApi.setIntake(v.enabled, v.regenerate),
    onSuccess: (res, v) => {
      qc.setQueryData(['support-intake', businessId], res.data?.data);
      toast({
        title: v.regenerate ? 'New link created' : v.enabled ? 'Support link turned on' : 'Support link turned off',
        description: v.regenerate ? 'The old link no longer works.' : undefined,
      });
      setConfirmRegen(false);
    },
    onError: (e: unknown) => {
      toast({
        title: 'Not saved',
        description: (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Failed to save',
        variant: 'destructive',
      });
      setConfirmRegen(false);
    },
  });

  if (!show || isError) return null;

  // The API builds the URL from the public address; fall back to this origin if
  // that is unset and only the slug came back.
  const link = intake?.url && /^https?:\/\//.test(intake.url)
    ? intake.url
    : intake?.slug && typeof window !== 'undefined' ? `${window.location.origin}/support/${intake.slug}` : null;

  async function copy() {
    if (!link) return;
    try {
      await navigator.clipboard.writeText(link);
      toast({ title: 'Link copied' });
    } catch {
      toast({ title: 'Could not copy', description: 'Select the link and copy it.', variant: 'destructive' });
    }
  }

  return (
    <Card>
      <CardHeader><CardTitle className="text-sm">Customer support link</CardTitle></CardHeader>
      <CardContent className="space-y-4 text-sm">
        <p className="text-muted-foreground">
          A public form where your customers can ask for help without an account. Requests appear under Support Requests.
        </p>
        {isLoading || !intake ? (
          <p className="text-muted-foreground">Loading…</p>
        ) : (
          <>
            <div className="flex items-center justify-between gap-4">
              <div>
                <p className="font-medium">Accept requests from the link</p>
                <p className="text-xs text-muted-foreground">
                  {intake.enabled ? 'On. Anyone with the link can send a request.' : 'Off. The link shows as not active.'}
                </p>
              </div>
              <Button
                size="sm"
                variant={intake.enabled ? 'outline' : 'default'}
                onClick={() => save.mutate({ enabled: !intake.enabled, regenerate: false })}
                disabled={save.isPending}
              >
                {intake.enabled ? 'Turn off' : 'Turn on'}
              </Button>
            </div>

            {link && (
              <div className="space-y-2">
                <Label htmlFor="support-link">Link</Label>
                <div className="flex flex-col sm:flex-row gap-2">
                  <Input id="support-link" readOnly value={link} className="font-mono text-xs" onFocus={(e) => e.currentTarget.select()} />
                  <Button type="button" variant="outline" size="sm" className="h-10" onClick={copy}>
                    <Copy className="h-3.5 w-3.5 mr-1" />
                    Copy
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-10"
                    onClick={() => setConfirmRegen(true)}
                    disabled={save.isPending}
                  >
                    <RefreshCw className="h-3.5 w-3.5 mr-1" />
                    New link
                  </Button>
                </div>
                {!intake.enabled && (
                  <p className="text-xs text-muted-foreground">The link is off, so it will not accept requests until you turn it on.</p>
                )}
              </div>
            )}
          </>
        )}
      </CardContent>

      <ConfirmDialog
        open={confirmRegen}
        onOpenChange={setConfirmRegen}
        title="Create a new link?"
        description="The current link stops working straight away. Anyone you gave it to will need the new one."
        confirmLabel="Create new link"
        destructive
        loading={save.isPending}
        onConfirm={() => intake && save.mutate({ enabled: intake.enabled, regenerate: true })}
      />
    </Card>
  );
}

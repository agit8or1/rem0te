'use client';

import { useCurrentUser, usePermissions } from '@/lib/auth';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { platformApi } from '@/lib/api-client';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { CheckCircle2, Circle, ChevronRight, ChevronLeft, Sparkles, Monitor, Server, Link2 } from 'lucide-react';
import Link from 'next/link';

const STEPS = [
  { label: 'Verify server', icon: Server },
  { label: 'Install RustDesk', icon: Monitor },
  { label: 'Add a device', icon: Sparkles },
  { label: "You're Ready!", icon: CheckCircle2 },
];

export default function QuickstartPage() {
  const [step, setStep] = useState(0);

  // 0.108 (F-20): the shell's own read of /auth/me, not a second one under another key.
  const { data: me } = useCurrentUser();
  // 0.114: the RustDesk server settings are a Platform Admin's read (GET /platform/:id).
  // Anyone else is not asked for them, and the steps say where they live instead of "Not set".
  const { isPlatformAdmin } = usePermissions();

  const tenantId: string = me?.tenantId ?? '';

  const { data: tenantData } = useQuery({
    queryKey: ['platform', tenantId], // 0.108 (F-20): the sidebar's key (brand-accent.ts), one fetch
    queryFn: () => platformApi.get(tenantId).then((r) => r.data?.data),
    enabled: !!tenantId && isPlatformAdmin,
  });

  const tenant = tenantData as Record<string, unknown> | undefined;
  const settings = tenant?.settings as Record<string, unknown> | undefined;
  const relayHost = (settings?.rustdeskRelayHost as string) ?? '';
  const publicKey = (settings?.rustdeskPublicKey as string) ?? '';

  const configCommand = relayHost
    // Commas, not semicolons: RustDesk splits this on ','. Must be run from an
    // elevated prompt against an installed RustDesk or it is ignored.
    ? `rustdesk --config "host=${relayHost},key=${publicKey},api=,relay=${relayHost},"`
    : null;

  const downloadPageUrl =
    typeof window !== 'undefined'
      ? `${window.location.origin}/download`
      : '/download';

  function goNext() {
    setStep((s) => Math.min(s + 1, STEPS.length - 1));
  }
  function goBack() {
    setStep((s) => Math.max(s - 1, 0));
  }

  return (
    <div className="p-6 space-y-6 max-w-2xl">
      <PageHeader
        title="Quick start"
        description="Get your remote support environment set up in a few steps."
      />

      <p className="text-sm text-muted-foreground" data-testid="quickstart-guided-setup">
        Setting up the server itself? <Link href="/setup" className="underline text-foreground">Guided setup</Link> checks
        every part of it, step by step (Platform Admins).
      </p>

      {/* Progress indicator. It wraps on a phone (UX P1-17: four steps were 11 px wider than 390). */}
      <nav aria-label="Quick start steps" className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {STEPS.map((s, i) => {
          // The per-step icon was replaced by the check/circle indicator below.
          const done = i < step;
          const active = i === step;
          return (
            <div key={i} className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setStep(i)}
                aria-current={active ? 'step' : undefined}
                className="flex items-center gap-1.5 text-sm font-medium transition-colors"
              >
                {done ? (
                  <CheckCircle2 className="h-4 w-4 text-primary" />
                ) : (
                  <Circle
                    className={`h-4 w-4 ${active ? 'text-primary' : 'text-muted-foreground'}`}
                  />
                )}
                <span className={active ? 'text-foreground' : done ? 'text-primary' : 'text-muted-foreground'}>
                  {s.label}
                </span>
              </button>
              {i < STEPS.length - 1 && (
                <ChevronRight className="h-3 w-3 text-muted-foreground shrink-0" />
              )}
            </div>
          );
        })}
      </nav>

      {/* Step content */}
      <div>
        {step === 0 && (
          <StepVerifyServer
            canRead={isPlatformAdmin}
            relayHost={relayHost}
            publicKey={publicKey}
            configCommand={configCommand}
          />
        )}
        {step === 1 && (
          <StepInstallRustDesk configCommand={configCommand} relayHost={relayHost} canRead={isPlatformAdmin} />
        )}
        {step === 2 && (
          <StepEnrollDevice downloadPageUrl={downloadPageUrl} />
        )}
        {step === 3 && (
          <StepReady />
        )}
      </div>

      {/* Navigation buttons */}
      <div className="flex items-center justify-between pt-2">
        <Button variant="outline" onClick={goBack} disabled={step === 0}>
          <ChevronLeft className="h-4 w-4 mr-1" />
          Back
        </Button>
        {step < STEPS.length - 1 ? (
          <Button onClick={goNext}>
            Next
            <ChevronRight className="h-4 w-4 ml-1" />
          </Button>
        ) : (
          <Link href="/quick-connect">
            <Button>
              <Link2 className="h-4 w-4 mr-2" />
              Go to Quick Connect
            </Button>
          </Link>
        )}
      </div>
    </div>
  );
}

function CodeBlock({ children }: { children: string }) {
  return (
    <pre className="rounded-md bg-muted px-4 py-3 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all">
      {children}
    </pre>
  );
}

function StepVerifyServer({
  canRead,
  relayHost,
  publicKey,
  configCommand,
}: {
  canRead: boolean;
  relayHost: string;
  publicKey: string;
  configCommand: string | null;
}) {
  if (!canRead) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Server className="h-4 w-4" />
            Step 1 — Server settings
          </CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground" data-testid="quickstart-server-admin">
            The RustDesk server settings (relay host and key) are set by a Platform Admin. Clients from the
            download page are already pointed at this server, so there is nothing to check here.
          </p>
        </CardContent>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Server className="h-4 w-4" />
          Step 1 — Verify Server Settings
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          Before anything else, make sure your RustDesk server settings are configured. These tell
          clients which server to connect to.
        </p>

        <div className="space-y-3">
          <div className="flex items-center justify-between gap-4 rounded-md border px-4 py-3">
            <div>
              <p className="text-sm font-medium">Relay host</p>
              <p className="text-xs text-muted-foreground mt-0.5">
                {relayHost || 'Not configured — go to Settings → RustDesk tab'}
              </p>
            </div>
            {relayHost ? (
              <Badge variant="secondary" className="text-status-success bg-status-success-soft shrink-0">
                <CheckCircle2 className="h-3 w-3 mr-1" />
                Set
              </Badge>
            ) : (
              <Badge variant="destructive" className="shrink-0">Not set</Badge>
            )}
          </div>

          <div className="flex items-center justify-between gap-4 rounded-md border px-4 py-3">
            <div>
              <p className="text-sm font-medium">Public key</p>
              <p className="text-xs text-muted-foreground mt-0.5 font-mono break-all">
                {publicKey || 'Not configured — go to Settings → RustDesk tab'}
              </p>
            </div>
            {publicKey ? (
              <Badge variant="secondary" className="text-status-success bg-status-success-soft shrink-0">
                <CheckCircle2 className="h-3 w-3 mr-1" />
                Set
              </Badge>
            ) : (
              <Badge variant="outline" className="shrink-0">Optional</Badge>
            )}
          </div>
        </div>

        {!relayHost && (
          <div className="rounded-md border border-status-warning-base/40 bg-status-warning-soft px-4 py-3 text-sm text-status-warning">
            Configure the relay host in{' '}
            <Link href="/settings" className="underline font-medium">
              Settings → RustDesk
            </Link>{' '}
            before continuing.
          </div>
        )}

        {configCommand && (
          <div className="space-y-2">
            <p className="text-sm font-medium">Auto-config command</p>
            <p className="text-xs text-muted-foreground">
              Run this on any machine to configure RustDesk to use this server:
            </p>
            <CodeBlock>{configCommand}</CodeBlock>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function StepInstallRustDesk({
  configCommand,
  relayHost,
  canRead,
}: {
  configCommand: string | null;
  relayHost: string;
  canRead: boolean;
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Monitor className="h-4 w-4" />
          Step 2 — Install RustDesk on Your Machine
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          To connect to a remote device you need RustDesk installed on your own machine, to reach
          devices.
        </p>

        <ol className="space-y-4 text-sm">
          <li className="flex gap-3">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary text-primary-foreground text-xs font-bold">
              1
            </span>
            <div className="space-y-1">
              <p className="font-medium">Download RustDesk</p>
              <p className="text-muted-foreground">
                Go to{' '}
                <a
                  href="https://rustdesk.com/download"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="underline"
                >
                  rustdesk.com/download
                </a>{' '}
                and download the installer for your OS. Install it normally.
              </p>
            </div>
          </li>

          <li className="flex gap-3">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary text-primary-foreground text-xs font-bold">
              2
            </span>
            <div className="space-y-1 w-full">
              <p className="font-medium">Configure it to use this server</p>
              {configCommand ? (
                <>
                  <p className="text-muted-foreground">
                    Run this command (as admin/sudo on Windows/Linux) to point RustDesk at your server:
                  </p>
                  <CodeBlock>{configCommand}</CodeBlock>
                </>
              ) : (
                <p className="text-muted-foreground">
                  {canRead
                    ? 'Complete Step 1 first (set the relay host in Settings) to get the config command.'
                    : 'Download RustDesk from this server\'s download page: it is already pointed at this server.'}
                </p>
              )}
              {relayHost && (
                <p className="text-muted-foreground">
                  Or open RustDesk, go to{' '}
                  <strong>Settings → Network</strong>, and set the ID/Relay server to{' '}
                  <code className="text-xs bg-muted px-1 py-0.5 rounded">{relayHost}</code>.
                </p>
              )}
            </div>
          </li>

          <li className="flex gap-3">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-primary text-primary-foreground text-xs font-bold">
              3
            </span>
            <div className="space-y-1">
              <p className="font-medium">Verify the connection</p>
              <p className="text-muted-foreground">
                RustDesk should show a numeric ID (e.g. <code className="text-xs bg-muted px-1 py-0.5 rounded">123 456 789</code>). If it
                stays blank or shows an error, check your firewall — ports 21115–21119 must be open on
                the server.
              </p>
            </div>
          </li>
        </ol>
      </CardContent>
    </Card>
  );
}

function StepEnrollDevice({ downloadPageUrl }: { downloadPageUrl: string }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Sparkles className="h-4 w-4" />
          Step 3 — Add a device
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-5">
        <p className="text-sm text-muted-foreground">
          Adding a device installs RustDesk (and, on Windows, the Rem0te agent) on it and enrols it into a
          customer, so you can connect without asking for its ID every time.
        </p>

        <div className="space-y-3">
          <p className="text-sm font-medium">Add device (recommended)</p>
          <p className="text-sm text-muted-foreground">
            Choose the customer and site, pick the operating system, copy the install command, and the page
            shows the device arriving and its first health.
          </p>
          <Link href="/endpoints/enroll">
            <Button>Open Add device</Button>
          </Link>
        </div>

        <div className="border-t pt-4 space-y-3">
          <p className="text-sm font-medium">Download page (for a person to fetch RustDesk themselves)</p>
          <p className="text-sm text-muted-foreground">
            This page offers RustDesk pre-configured for your server. It does not enrol the device: use Add
            device for that.
          </p>
          <CodeBlock>{downloadPageUrl}</CodeBlock>
          <p className="text-xs text-muted-foreground">
            The download page is enabled in Settings → General → Download Page.
          </p>
        </div>
      </CardContent>
    </Card>
  );
}

function StepReady() {
  return (
    <Card className="border-primary/40 bg-primary/5">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <CheckCircle2 className="h-5 w-5 text-primary" />
          You&apos;re Ready!
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          These are the steps this guide walked through. It does not check them for you; the
          pages it links to do:
        </p>

        <ul className="space-y-2 text-sm">
          <li className="flex items-start gap-2">
            <CheckCircle2 className="h-4 w-4 text-primary mt-0.5 shrink-0" />
            <span>RustDesk server configured (relay host + public key in Settings)</span>
          </li>
          <li className="flex items-start gap-2">
            <CheckCircle2 className="h-4 w-4 text-primary mt-0.5 shrink-0" />
            <span>RustDesk installed on your machine and pointed at this server</span>
          </li>
          <li className="flex items-start gap-2">
            <CheckCircle2 className="h-4 w-4 text-primary mt-0.5 shrink-0" />
            <span>A device added from Add device — its page shows whether it really arrived</span>
          </li>
        </ul>

        <div className="flex flex-wrap gap-3 pt-2">
          <Link href="/quick-connect">
            <Button>
              <Link2 className="h-4 w-4 mr-2" />
              Connect to a device
            </Button>
          </Link>
          <Link href="/endpoints">
            <Button variant="outline">
              <Monitor className="h-4 w-4 mr-2" />
              View devices
            </Button>
          </Link>
          <Link href="/help">
            <Button variant="ghost">View Help &amp; Docs</Button>
          </Link>
        </div>
      </CardContent>
    </Card>
  );
}

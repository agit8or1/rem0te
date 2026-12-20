'use client';

import { useEffect, useState, useSyncExternalStore, type FormEvent } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Apple, CheckCircle2, Download, Loader2, Monitor, Server, Shield, ShieldCheck } from 'lucide-react';
import { publicInvitationApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useBrowserValue } from '@/lib/client-hooks';

interface InvitationView {
  technician: string;
  organization: string;
  customerName: string;
  expiresAt: string;
  configured: boolean;
  downloads: { os: 'windows' | 'macos' | 'linux'; label: string; path: string }[];
  relay: { host: string; key: string } | null;
}

type ApiError = { response?: { status?: number; data?: { message?: string | string[] } } };

const OS_ICON = { windows: Monitor, macos: Apple, linux: Server } as const;
const OS_HINT: Record<string, string> = {
  windows: 'Double-click the downloaded file. If Windows asks, choose “More info” then “Run anyway”.',
  macos: 'Right-click the downloaded file and choose “Open”, then “Open” again. A window appears: leave it open.',
  linux: 'Open a terminal where the file downloaded and run: bash "rem0te-quick-connect.sh"',
};

const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const noSubscribe = () => () => {};

/**
 * The invitation's token, from the address's fragment (#…), which a browser
 * never sends to a server: it is in no access log and no Referer. Read once
 * and kept, because the page takes it out of the address bar (below).
 */
let takenToken: string | null = null;
function readToken(): string | null {
  let t = '';
  try { t = window.location.hash.replace(/^#/, ''); } catch { t = ''; }
  if (t) takenToken = TOKEN_RE.test(t) ? t : null;
  return takenToken;
}

function errorText(e: unknown): string {
  const err = e as ApiError;
  if (err?.response?.status === 429) return 'Too many attempts. Please wait a minute and try again.';
  const m = err?.response?.data?.message;
  return (Array.isArray(m) ? m.join(' ') : m) ?? 'Something went wrong. Please try again.';
}

/**
 * A support invitation, the person's side (0.241, §237). Public: the person
 * has no account and no Rem0te agent. The page says who is asking and what
 * will happen, hands out the RustDesk client this server preconfigures, and
 * takes back the ID it shows. Sending the ID uses the link up.
 *
 * It never claims more than RustDesk does: the person's own RustDesk asks
 * them to accept the connection, and they can end it at any time.
 */
export default function SupportInvitationPage() {
  const token = useBrowserValue<string | null | undefined>(readToken, undefined);
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false);
  const [rustdeskId, setRustdeskId] = useState('');
  const [acknowledged, setAcknowledged] = useState(false);

  useEffect(() => {
    try { if (window.location.hash) window.history.replaceState(null, '', window.location.pathname); } catch { /* nothing to take out */ }
    return () => { takenToken = null; };
  }, []);

  const view = useQuery<InvitationView>({
    queryKey: ['support-invitation', token],
    queryFn: () => publicInvitationApi.open(token as string).then((r) => r.data?.data),
    enabled: !!token,
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: Infinity,
  });

  const accept = useMutation({
    mutationFn: () => publicInvitationApi.accept(token as string, rustdeskId.trim(), acknowledged).then((r) => r.data?.data as { accepted: boolean; technician: string }),
  });

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (!rustdeskId.trim() || !acknowledged) return;
    accept.mutate();
  }

  if (token === undefined || (token && view.isLoading)) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-muted/30">
        <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" aria-label="Loading" />
      </main>
    );
  }

  if (!token || view.isError || !view.data) {
    const limited = (view.error as ApiError)?.response?.status === 429;
    return (
      <main className="flex min-h-screen items-center justify-center bg-muted/30 p-6">
        <div className="w-full max-w-md rounded-lg border bg-card p-8 text-center shadow-sm" data-testid="invitation-not-valid">
          <Shield className="mx-auto mb-3 h-8 w-8 text-muted-foreground" aria-hidden="true" />
          <h1 className="text-lg font-semibold">{limited ? 'Too many attempts' : 'This support link is not valid'}</h1>
          <p className="mt-2 text-sm text-muted-foreground">
            {limited
              ? 'Please wait a minute and open the link again.'
              : 'It may have been used already, have expired or been withdrawn. Ask the person helping you for a new one.'}
          </p>
        </div>
      </main>
    );
  }

  const v = view.data;
  const expires = new Date(v.expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  return (
    <main className="min-h-screen bg-muted/30 py-10 px-4 sm:px-6">
      <div className="mx-auto w-full max-w-2xl space-y-6">
        <header className="flex items-center gap-3">
          <ShieldCheck className="h-7 w-7 text-primary" aria-hidden="true" />
          <span className="text-lg font-semibold">{v.organization}</span>
        </header>

        {accept.isSuccess ? (
          <section className="rounded-lg border bg-card p-6 sm:p-8 shadow-sm space-y-4" data-testid="invitation-sent">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="h-5 w-5 text-status-success" aria-hidden="true" />
              <h1 className="text-xl font-semibold">Your ID was sent</h1>
            </div>
            <p className="text-sm">
              {accept.data?.technician ?? v.technician} will connect shortly. Keep RustDesk open.
            </p>
            <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
              <li>When RustDesk asks whether to let them in, choose <strong className="text-foreground">Accept</strong>. Nobody sees your screen until you do.</li>
              <li>If RustDesk asks them for a password instead, read them the one-time password it shows you.</li>
              <li>You can end the session at any time: click <strong className="text-foreground">Disconnect</strong> in RustDesk, or close it.</li>
            </ul>
            <p className="text-xs text-muted-foreground">This link has now been used and will not work again.</p>
          </section>
        ) : (
          <section className="rounded-lg border bg-card p-6 sm:p-8 shadow-sm">
            <h1 className="text-2xl font-bold tracking-tight">Remote support from {v.technician}</h1>
            <p className="mt-2 text-sm text-muted-foreground">
              {v.technician} at {v.organization} has asked to help you with your computer ({v.customerName}). This link
              works once, until {expires}.
            </p>

            <h2 className="mt-6 text-base font-semibold">What will happen</h2>
            <ol className="mt-3 list-decimal space-y-2 pl-5 text-sm">
              <li>Download and run RustDesk below. It is set up for {v.organization}&apos;s server. Nothing is installed.</li>
              <li>RustDesk shows an <strong>ID</strong>. Enter it below and send it.</li>
              <li>{v.technician} connects. <strong>RustDesk on your screen asks you to accept</strong>; nobody sees your screen until you do.</li>
              <li>You can disconnect at any time: click Disconnect in RustDesk, or close it.</li>
            </ol>

            <h2 className="mt-6 text-base font-semibold">1. Get RustDesk</h2>
            <div className="mt-3 space-y-2">
              {!v.configured || v.downloads.length === 0 ? (
                <p className="rounded-md border bg-muted/40 p-4 text-sm text-muted-foreground">
                  No download is available right now. Please tell {v.technician}.
                </p>
              ) : (
                v.downloads.map((d) => {
                  const Icon = OS_ICON[d.os];
                  return (
                    <div key={d.os} className="space-y-1">
                      <Button asChild variant="outline" className="w-full justify-center">
                        <a href={d.path}>
                          <Icon className="mr-2 h-4 w-4" aria-hidden="true" />
                          Download for {d.label}
                          <Download className="ml-2 h-4 w-4" aria-hidden="true" />
                        </a>
                      </Button>
                      {OS_HINT[d.os] && <p className="px-1 text-xs text-muted-foreground">{OS_HINT[d.os]}</p>}
                    </div>
                  );
                })
              )}
              {v.relay && (
                <details className="rounded-md border p-3 text-sm">
                  <summary className="cursor-pointer font-medium">Already have RustDesk? Use these server settings</summary>
                  <dl className="mt-2 space-y-1 text-xs">
                    <div><dt className="inline font-medium">ID server and relay server: </dt><dd className="inline font-mono break-all">{v.relay.host}</dd></div>
                    <div><dt className="inline font-medium">Key: </dt><dd className="inline font-mono break-all">{v.relay.key}</dd></div>
                  </dl>
                  <p className="mt-2 text-xs text-muted-foreground">The key is public: it lets RustDesk check it is talking to the right server. It is not a password.</p>
                </details>
              )}
            </div>

            <h2 className="mt-6 text-base font-semibold">2. Send your ID</h2>
            <form onSubmit={onSubmit} className="mt-3 space-y-4" noValidate method="post" action="#">
              <div className="space-y-1.5">
                <Label htmlFor="inv-id">The ID RustDesk shows</Label>
                <Input
                  id="inv-id"
                  inputMode="numeric"
                  autoComplete="off"
                  maxLength={24}
                  placeholder="123 456 789"
                  value={rustdeskId}
                  onChange={(e) => setRustdeskId(e.target.value)}
                  className="font-mono text-lg tracking-wider"
                />
                <p className="text-xs text-muted-foreground">Only the ID. Do not type the password here.</p>
              </div>
              <div className="flex items-start gap-2">
                <input
                  id="inv-ack"
                  type="checkbox"
                  className="mt-1 h-4 w-4"
                  checked={acknowledged}
                  onChange={(e) => setAcknowledged(e.target.checked)}
                />
                <Label htmlFor="inv-ack" className="text-sm font-normal leading-snug">
                  I understand that {v.technician} will see and control my screen once I accept in RustDesk, and that I can
                  disconnect at any time.
                </Label>
              </div>

              {accept.isError && <p className="text-sm text-destructive" role="alert">{errorText(accept.error)}</p>}

              <Button type="submit" className="w-full" disabled={!hydrated || !rustdeskId.trim() || !acknowledged || accept.isPending}>
                {accept.isPending ? 'Sending…' : 'Send my ID'}
              </Button>
            </form>
          </section>
        )}
      </div>
    </main>
  );
}

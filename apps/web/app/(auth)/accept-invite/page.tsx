'use client';

import { useEffect, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import axios from 'axios';
import { Shield } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Card, CardContent, CardDescription, CardHeader } from '@/components/ui/card';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useBrowserValue } from '@/lib/client-hooks';
import {
  INVITE_TOKEN_RE, PASSWORD_MIN, acceptError, passwordFormProblem, stepAfterAccept, type AcceptStep,
} from '@/lib/invite-accept';

// The shared client turns a 401 into a reload of /login, which would wipe
// this page's reason. These calls go through a plain instance, as sign-in's
// passkey call does.
const bare = axios.create({ baseURL: '/api/v1', withCredentials: true, headers: { 'Content-Type': 'application/json' } });

type ApiError = { response?: { data?: { code?: string; message?: string } } };
const errOf = (e: unknown) => acceptError((e as ApiError)?.response?.data);

/**
 * Accept an invitation (0.166, §157). Public: the person has no session yet.
 *
 * Opening the page uses nothing up (mail scanners follow links): only the
 * button posts the token, once, with the password the person chose. The
 * token is taken out of the address bar as soon as it is read, so it is not
 * left in the history or sent on as a referrer.
 */
const noSubscribe = () => () => {};

/**
 * The invite token, read from the address once and kept (0.198.2): the page
 * takes it out of the address bar after reading it, so a second read would find
 * nothing. A new link (an address with a token in it again) is read afresh,
 * and leaving the page forgets it (the effect below).
 */
let takenToken: string | null = null;
function readInviteToken(): string | null {
  let t: string | null = null;
  try { t = new URLSearchParams(window.location.search).get('token'); } catch { t = null; }
  if (t !== null) takenToken = INVITE_TOKEN_RE.test(t) ? t : null;
  return takenToken;
}

export default function AcceptInvitePage() {
  const router = useRouter();
  const confirmAsk = useConfirm();
  const token = useBrowserValue<string | null | undefined>(readInviteToken, undefined);
  const [password, setPassword] = useState('');
  const [again, setAgain] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  // 0.197.2: no native submit before hydration (see the sign-in page): it would put the new password in a GET query.
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false);
  const [step, setStep] = useState<AcceptStep | 'form'>('form');
  const [setup, setSetup] = useState<{ qrCodeUrl: string; secret: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    try {
      if (new URLSearchParams(window.location.search).get('token')) window.history.replaceState(null, '', window.location.pathname);
    } catch { /* nothing to take out */ }
    // The kept token lives only as long as this page: leaving forgets it, so a
    // later visit without a token in its address reads "no token", as before.
    return () => { takenToken = null; };
  }, []);

  useEffect(() => {
    if (step !== 'enrol' || setup) return;
    bare.post('/auth/invite/mfa/setup')
      .then((r) => setSetup(r.data?.data ?? null))
      .catch((e) => setError(errOf(e)));
  }, [step, setup]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!token) return;
    const problem = passwordFormProblem(password, again);
    if (problem) { setError(problem); passwordRef.current?.focus(); return; }
    setError('');
    setBusy(true);
    try {
      const r = await bare.post('/auth/invite/accept', { token, password });
      const next = stepAfterAccept(r.data?.data);
      setPassword(''); setAgain('');
      if (next) setStep(next);
      else setError('The invitation could not be accepted. Try again shortly.');
    } catch (err) {
      setError(errOf(err));
      passwordRef.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  async function confirmCode(e: FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const r = await bare.post('/auth/invite/mfa/confirm', { code });
      setCodes(r.data?.data?.recoveryCodes ?? []);
    } catch (err) {
      setError(errOf(err));
      codeRef.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  async function finish() {
    const ok = await confirmAsk({
      title: 'Saved your recovery codes?',
      description: 'Each code signs you in once if you lose your authenticator. They are not shown again.',
      confirmLabel: 'I have saved them',
    });
    if (ok) router.push('/dashboard');
  }

  const alert = error ? <p id="accept-error" role="alert" className="text-sm text-destructive">{error}</p> : null;

  let body: ReactNode;
  if (token === undefined) {
    body = <p role="status" className="text-sm text-muted-foreground">Reading the link…</p>;
  } else if (token === null && step === 'form') {
    body = (
      <p className="text-sm text-muted-foreground" data-testid="accept-invite-no-token">
        This page needs the link from your invitation. Open the link in the email or message you were sent.
        If it has expired, ask whoever invited you for a new one.
      </p>
    );
  } else if (step === 'signin') {
    body = (
      <div className="space-y-3" data-testid="accept-invite-done">
        <StatusBadge tone="success" label="Password set" />
        <p className="text-sm">Your account is ready. Sign in with your email address (or your username, shown on My account) and the password you chose.</p>
        <Button asChild className="w-full"><Link href="/login">Sign in</Link></Button>
      </div>
    );
  } else if (step === 'existing') {
    body = (
      <div className="space-y-3" data-testid="accept-invite-existing">
        <StatusBadge tone="info" label="Already has an account" />
        <p className="text-sm">
          This email address already has a Rem0te account, and you have been added. Your password was not changed:
          sign in with the one you already use.
        </p>
        <Button asChild className="w-full"><Link href="/login">Sign in</Link></Button>
      </div>
    );
  } else if (step === 'enrol' && codes) {
    body = (
      <div className="space-y-3" data-testid="accept-invite-codes">
        <StatusBadge tone="success" label="Authenticator on" />
        <p className="text-sm">Save these recovery codes somewhere safe. Each one signs you in once if you lose your authenticator.</p>
        <ScrollRegion label="Recovery codes" className="max-h-48 overflow-y-auto rounded-md border bg-muted/40 p-2">
          <ul className="grid grid-cols-2 gap-1 font-mono text-sm">
            {codes.map((c) => <li key={c} className="px-2 py-1 tracking-wider">{c}</li>)}
          </ul>
        </ScrollRegion>
        <Button className="w-full" onClick={finish}>Continue to the console</Button>
      </div>
    );
  } else if (step === 'enrol') {
    body = (
      <form onSubmit={confirmCode} method="post" className="space-y-4" data-testid="accept-invite-enrol">
        <StatusBadge tone="pending" label="One more step" />
        <p id="accept-enrol-help" className="text-sm">
          Your organisation requires a second factor. Scan this code with an authenticator app, then enter the
          six-digit code it shows.
        </p>
        {setup ? (
          <>
            <div className="flex justify-center">
              {/* A data: URL made by the API; next/image would refuse it without a loader. */}
              <img src={setup.qrCodeUrl} alt="Authenticator QR code" width={180} height={180} className="rounded border" />
            </div>
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground" id="accept-secret-label">Or enter this key by hand:</p>
              <code aria-labelledby="accept-secret-label" className="block break-all rounded bg-muted px-2 py-1.5 text-xs">{setup.secret}</code>
            </div>
          </>
        ) : (!error && <p role="status" className="text-sm text-muted-foreground">Preparing your authenticator…</p>)}
        <div className="space-y-2">
          <Label htmlFor="accept-code">Six-digit code</Label>
          <Input
            id="accept-code" ref={codeRef} inputMode="numeric" autoComplete="one-time-code" maxLength={6} autoFocus
            value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
            aria-invalid={error ? true : undefined} aria-describedby={error ? 'accept-error accept-enrol-help' : 'accept-enrol-help'}
          />
        </div>
        {alert}
        <Button type="submit" className="w-full" disabled={busy || code.length !== 6 || !setup}>
          {busy ? 'Checking…' : 'Turn on and sign in'}
        </Button>
      </form>
    );
  } else {
    body = (
      <form onSubmit={submit} method="post" className="space-y-4" data-testid="accept-invite-form">
        <div className="space-y-2">
          <Label htmlFor="accept-password">Choose a password</Label>
          <Input
            id="accept-password" ref={passwordRef} type="password" autoComplete="new-password" required
            value={password} onChange={(e) => setPassword(e.target.value)}
            aria-invalid={error ? true : undefined} aria-describedby={error ? 'accept-hint accept-error' : 'accept-hint'}
          />
          <p id="accept-hint" className="text-xs text-muted-foreground">At least {PASSWORD_MIN} characters. Your organisation may ask for more.</p>
        </div>
        <div className="space-y-2">
          <Label htmlFor="accept-password-again">Type it again</Label>
          <Input
            id="accept-password-again" type="password" autoComplete="new-password" required
            value={again} onChange={(e) => setAgain(e.target.value)}
          />
        </div>
        {alert}
        <Button type="submit" className="w-full" disabled={busy || !hydrated}>
          {busy ? 'Setting your password…' : 'Set password and join'}
        </Button>
        <p className="text-xs text-muted-foreground">
          The link works once. If you already have a Rem0te account, nothing about it changes: you will sign in
          with the password you already use.
        </p>
      </form>
    );
  }

  return (
    <div className="min-h-screen flex flex-col items-center justify-center bg-muted/40 px-4">
      <main className="w-full max-w-sm">
        <Card>
          <CardHeader className="space-y-3 pb-4">
            <div className="flex items-center gap-2">
              <Shield className="h-6 w-6 text-primary" aria-hidden="true" />
              <h1 className="text-2xl font-bold leading-none tracking-tight">Accept your invitation</h1>
            </div>
            <CardDescription>Set up your Rem0te account.</CardDescription>
          </CardHeader>
          <CardContent>{body}</CardContent>
        </Card>
      </main>
    </div>
  );
}

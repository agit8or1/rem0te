'use client';

import { useEffect, useRef, useState, FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import axios from 'axios';
import { authApi } from '@/lib/api-client';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

// The shared client turns a 401 into a reload of /login, which would wipe
// this page's reason (an expired step). Enrolment goes through a plain
// instance, as the invitation page's does.
const bare = axios.create({ baseURL: '/api/v1', withCredentials: true, headers: { 'Content-Type': 'application/json' } });
type ApiError = { response?: { data?: { code?: string; message?: string } } };
const enrolError = (e: unknown) => {
  const d = (e as ApiError)?.response?.data;
  if (d?.code === 'MFA_ENROLMENT_EXPIRED') return 'This step has expired. Sign in again to set up your authenticator.';
  if (d?.code === 'MFA_ENROLMENT_CODE') return 'That code did not match. Check the time on your phone and try the next code.';
  return d?.message && typeof d.message === 'string' ? d.message : 'Something went wrong. Sign in again to continue.';
};

/**
 * Enrolment at sign-in (0.178, §168, sec.mfa-enrol-at-sign-in). The sign-in
 * left an enrolment token in the HttpOnly cookie, because the organisation
 * requires a second factor and the account has none. The page never sees the
 * token: it asks the three /auth/mfa/enrol routes, and only the first
 * verified code signs the person in.
 */
function EnrolPanel() {
  const router = useRouter();
  const confirmAsk = useConfirm();
  const [setup, setSetup] = useState<{ qrCodeUrl: string; secret: string } | null>(null);
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    bare.post('/auth/mfa/enrol/setup')
      .then((r) => setSetup(r.data?.data ?? null))
      .catch((e) => setError(enrolError(e)));
  }, []);

  async function confirmCode(e: FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const r = await bare.post('/auth/mfa/enrol/confirm', { code });
      setCodes(r.data?.data?.recoveryCodes ?? []);
    } catch (err) {
      setError(enrolError(err));
      setCode('');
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

  const alert = error ? <p id="enrol-error" role="alert" className="text-sm text-destructive">{error}</p> : null;

  if (codes) {
    return (
      <div className="space-y-3" data-testid="mfa-enrol-codes">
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
  }
  return (
    <form onSubmit={confirmCode} className="space-y-4" data-testid="mfa-enrol">
      <StatusBadge tone="pending" label="Set up an authenticator" />
      <p id="enrol-help" className="text-sm">
        Your organisation requires a second factor, and this account does not have one yet. Scan this code with an
        authenticator app, then enter the six-digit code it shows. You are signed in only once the code is accepted.
      </p>
      {setup ? (
        <>
          <div className="flex justify-center">
            {/* A data: URL made by the API; next/image would refuse it without a loader. */}
            <img src={setup.qrCodeUrl} alt="Authenticator QR code" width={180} height={180} className="rounded border" />
          </div>
          <div className="space-y-1">
            <p className="text-xs text-muted-foreground" id="enrol-secret-label">Or enter this key by hand:</p>
            <code aria-labelledby="enrol-secret-label" className="block break-all rounded bg-muted px-2 py-1.5 text-xs">{setup.secret}</code>
          </div>
        </>
      ) : (!error && <p role="status" className="text-sm text-muted-foreground">Preparing your authenticator…</p>)}
      <div className="space-y-2">
        <Label htmlFor="enrol-code">Six-digit code</Label>
        <Input
          id="enrol-code" ref={codeRef} inputMode="numeric" autoComplete="one-time-code" maxLength={6} autoFocus
          value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
          aria-invalid={error ? true : undefined} aria-describedby={error ? 'enrol-error enrol-help' : 'enrol-help'}
        />
      </div>
      {alert}
      <Button type="submit" className="w-full" disabled={busy || code.length !== 6 || !setup}>
        {busy ? 'Checking…' : 'Turn on and sign in'}
      </Button>
      <p className="text-xs text-muted-foreground">
        <Link href="/login" className="underline underline-offset-2">Back to sign-in</Link>
      </p>
    </form>
  );
}

export default function MfaPage() {
  // 0.178 (§168): which form, from the server's word on the cookie.
  const [enrol, setEnrol] = useState<boolean | null>(null);
  useEffect(() => {
    bare.get('/auth/mfa/enrol')
      .then((r) => setEnrol(r.data?.data?.pending === true))
      .catch(() => setEnrol(false));
  }, []);
  if (enrol === null) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-muted/40 px-4">
        <p role="status" className="text-sm text-muted-foreground">Loading…</p>
      </div>
    );
  }
  if (enrol) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-muted/40 px-4">
        <Card className="w-full max-w-sm">
          <CardHeader>
            <CardTitle>Two-Factor Authentication</CardTitle>
            <CardDescription>One more step before you sign in</CardDescription>
          </CardHeader>
          <CardContent><EnrolPanel /></CardContent>
        </Card>
      </div>
    );
  }
  return <VerifyForm />;
}

function VerifyForm() {
  const router = useRouter();
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleVerify(e: FormEvent) {
    e.preventDefault();
    // 0.159 (ux.screen-reader-run): Verify is disabled while the request is
    // out, which drops its focus to the document; a refusal puts focus back
    // in this form's field, and the message below is an alert.
    const field = (e.currentTarget as HTMLFormElement).querySelector('input');
    setError('');
    setLoading(true);
    try {
      await authApi.verifyMfa(code);
      router.push('/dashboard');
    } catch {
      setError('Invalid code. Try again.');
      field?.focus();
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-muted/40 px-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle>Two-Factor Authentication</CardTitle>
          <CardDescription>Enter your authenticator code to continue</CardDescription>
        </CardHeader>
        <CardContent>
          <Tabs defaultValue="totp">
            <TabsList className="w-full mb-4">
              <TabsTrigger value="totp" className="flex-1">Authenticator</TabsTrigger>
              <TabsTrigger value="recovery" className="flex-1">Recovery code</TabsTrigger>
            </TabsList>
            <TabsContent value="totp">
              <form onSubmit={handleVerify} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="code">6-digit code</Label>
                  <Input
                    id="code"
                    type="text"
                    inputMode="numeric"
                    pattern="\d{6}"
                    maxLength={6}
                    placeholder="000000"
                    value={code}
                    onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                    autoComplete="one-time-code"
                    // 0.233.5: the only thing to do on this page is type the
                    // code, so the field has the cursor when the page opens
                    // (it used to need a click). The recovery field does not:
                    // focus moving into a panel as its tab is chosen would
                    // pull keyboard users off the tab list.
                    autoFocus
                    required
                  />
                </div>
                {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
                <Button type="submit" className="w-full" disabled={loading || code.length !== 6}>
                  {loading ? 'Verifying…' : 'Verify'}
                </Button>
              </form>
            </TabsContent>
            <TabsContent value="recovery">
              <form onSubmit={handleVerify} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="recovery">Recovery code</Label>
                  <Input
                    id="recovery"
                    type="text"
                    placeholder="xxxxxxxxxxxxxxxx"
                    value={code}
                    onChange={(e) => setCode(e.target.value.trim())}
                    required
                  />
                </div>
                {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
                <Button type="submit" className="w-full" disabled={loading}>
                  {loading ? 'Verifying…' : 'Use recovery code'}
                </Button>
              </form>
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>
    </div>
  );
}

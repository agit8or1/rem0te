'use client';

import { useCurrentUser } from '@/lib/auth';
import { Suspense, useState, useSyncExternalStore } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { authApi, mfaApi, passkeysApi, ssoApi } from '@/lib/api-client';
import { FLOOR_POLICY, passwordBreaks, describePolicy, type PasswordPolicy } from '@/lib/password-policy';
import { createPasskey, passkeysSupported, errorMessage } from '@/lib/webauthn';
import { ssoErrorMessage } from '@/lib/sso-errors';
import { ConfirmDialog } from '@/components/common/confirm-dialog';
import { formatDate } from '@/lib/utils';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useToast } from '@/hooks/use-toast';
import { ShieldCheck, ShieldOff, KeyRound, User, Copy, Check, Fingerprint, Link2, CheckCircle2, AlertTriangle, X } from 'lucide-react';
import Image from 'next/image';

// ─── Profile Tab ────────────────────────────────────────────────────────────

function ProfileTab() {
  const { toast } = useToast();
  const qc = useQueryClient();

  // 0.108 (F-20): the shell's own read of /auth/me, not a second one under another key.
  const { data: me } = useCurrentUser();
  const { data: profile } = useQuery({
    queryKey: ['auth-profile'],
    queryFn: () => authApi.profile().then(r => r.data?.data),
  });

  type ProfileForm = {
    firstName: string; lastName: string; email: string; username: string;
    phone: string; jobTitle: string;
    address: string; city: string; state: string; country: string; postalCode: string;
    timeZone: string;
  };
  const empty: ProfileForm = {
    firstName: '', lastName: '', email: '', username: '', phone: '', jobTitle: '',
    address: '', city: '', state: '', country: '', postalCode: '', timeZone: '',
  };
  // 0.198.2: the user's edits; until the first one the form shows the profile as read.
  const [edits, setEdits] = useState<ProfileForm | null>(null);
  const loaded = !!profile;
  const p = (profile ?? {}) as Partial<ProfileForm>;
  const form: ProfileForm = edits ?? (profile ? {
    firstName:  p.firstName  ?? '',
    lastName:   p.lastName   ?? '',
    email:      p.email      ?? '',
    username:   p.username   ?? '',
    phone:      p.phone      ?? '',
    jobTitle:   p.jobTitle   ?? '',
    address:    p.address    ?? '',
    city:       p.city       ?? '',
    state:      p.state      ?? '',
    country:    p.country    ?? '',
    postalCode: p.postalCode ?? '',
    timeZone:   p.timeZone   ?? '',
  } : empty);
  // Changing the address a password reset goes to, or the name you sign in
  // with (0.323, §343), needs the password.
  const [currentPassword, setCurrentPassword] = useState('');
  const savedEmail = (profile as { email?: string } | undefined)?.email ?? '';
  const savedUsername = (profile as { username?: string } | undefined)?.username ?? '';
  const emailChanged = loaded && form.email.trim().toLowerCase() !== savedEmail.toLowerCase();
  const usernameChanged = loaded && !!savedUsername && form.username.trim().toLowerCase() !== savedUsername.toLowerCase();
  const needsPassword = emailChanged || usernameChanged;
  const set = <K extends keyof ProfileForm>(k: K, v: ProfileForm[K]) =>
    setEdits((f) => ({ ...(f ?? form), [k]: v }));

  const mutation = useMutation({
    mutationFn: () => {
      // The username is sent only when it changed: an API older than 0.323 has no such field.
      const { username, ...rest } = form;
      const body = usernameChanged ? { ...rest, username: username.trim() } : rest;
      return authApi.updateProfile(needsPassword ? { ...body, currentPassword } : body);
    },
    onSuccess: () => {
      setCurrentPassword('');
      toast({ title: 'Profile updated' });
      qc.invalidateQueries({ queryKey: ['auth-profile'] });
      qc.invalidateQueries({ queryKey: ['auth', 'me'] });
      qc.invalidateQueries({ queryKey: ['members'] });
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Update failed';
      toast({ title: 'Error', description: msg, variant: 'destructive' });
    },
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><User className="h-4 w-4" /> Profile</CardTitle>
        <CardDescription>Contact information and mailing address for this user.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-6 max-w-2xl">
        <div>
          <p className="text-sm font-medium mb-2">Identity</p>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label htmlFor="acct-first-name">First name</Label>
              <Input id="acct-first-name" value={form.firstName} onChange={e => set('firstName', e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="acct-last-name">Last name</Label>
              <Input id="acct-last-name" value={form.lastName} onChange={e => set('lastName', e.target.value)} />
            </div>
            <div className="space-y-1 col-span-2">
              <Label htmlFor="acct-username">Username</Label>
              <Input id="acct-username" autoComplete="username" autoCapitalize="none" spellCheck={false}
                value={form.username} onChange={e => set('username', e.target.value)} aria-describedby="acct-username-hint" />
              <p id="acct-username-hint" className="text-xs text-muted-foreground">
                What you sign in with: 3 to 150 letters, digits or @ . + _ - (not case-sensitive). Your email address keeps working too.
              </p>
            </div>
            <div className="space-y-1 col-span-2">
              <Label htmlFor="acct-email">Email</Label>
              <Input id="acct-email" type="email" value={form.email} onChange={e => set('email', e.target.value)} />
            </div>
            {needsPassword && (
              <div className="space-y-1 col-span-2">
                <Label htmlFor="acct-current-password">Current password</Label>
                <Input id="acct-current-password"
                  type="password" autoComplete="current-password" value={currentPassword}
                  onChange={e => setCurrentPassword(e.target.value)}
                  placeholder="Required to change your username or email address"
                />
              </div>
            )}
            <div className="space-y-1">
              <Label htmlFor="acct-phone">Phone</Label>
              <Input id="acct-phone" value={form.phone} onChange={e => set('phone', e.target.value)} placeholder="+1 555 555 0100" />
            </div>
            <div className="space-y-1">
              <Label htmlFor="acct-job-title">Job title</Label>
              <Input id="acct-job-title" value={form.jobTitle} onChange={e => set('jobTitle', e.target.value)} placeholder="e.g. Support Technician" />
            </div>
          </div>
        </div>
        <div>
          <p className="text-sm font-medium mb-2">Mailing address</p>
          <div className="grid grid-cols-6 gap-3">
            <div className="space-y-1 col-span-6">
              <Label htmlFor="acct-street">Street</Label>
              <Input id="acct-street" value={form.address} onChange={e => set('address', e.target.value)} placeholder="123 Main St" />
            </div>
            <div className="space-y-1 col-span-2">
              <Label htmlFor="acct-city">City</Label>
              <Input id="acct-city" value={form.city} onChange={e => set('city', e.target.value)} />
            </div>
            <div className="space-y-1 col-span-2">
              <Label htmlFor="acct-state-region">State / region</Label>
              <Input id="acct-state-region" value={form.state} onChange={e => set('state', e.target.value)} />
            </div>
            <div className="space-y-1 col-span-2">
              <Label htmlFor="acct-postal-code">Postal code</Label>
              <Input id="acct-postal-code" value={form.postalCode} onChange={e => set('postalCode', e.target.value)} />
            </div>
            <div className="space-y-1 col-span-3">
              <Label htmlFor="acct-country">Country</Label>
              <Input id="acct-country" value={form.country} onChange={e => set('country', e.target.value)} />
            </div>
            <div className="space-y-1 col-span-3">
              <Label htmlFor="acct-time-zone">Time zone</Label>
              <Input id="acct-time-zone" value={form.timeZone} onChange={e => set('timeZone', e.target.value)} placeholder="America/New_York" />
            </div>
          </div>
        </div>
        <div className="text-xs text-muted-foreground">
          Role: <span className="font-medium">{me?.roleType ?? '—'}</span>
          {me?.isPlatformAdmin && <span className="ml-2 text-status-warning font-medium">Platform Admin</span>}
        </div>
        <Button onClick={() => mutation.mutate()} disabled={mutation.isPending}>
          {mutation.isPending ? 'Saving…' : 'Save changes'}
        </Button>
      </CardContent>
    </Card>
  );
}

// ─── Password Tab ────────────────────────────────────────────────────────────

function PasswordTab() {
  const { toast } = useToast();
  const [current, setCurrent]   = useState('');
  const [next,    setNext]      = useState('');
  const [confirm, setConfirm]   = useState('');

  const mutation = useMutation({
    mutationFn: () => authApi.changePassword(current, next),
    onSuccess: () => {
      toast({ title: 'Password changed' });
      setCurrent(''); setNext(''); setConfirm('');
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Failed to change password';
      toast({ title: 'Error', description: msg, variant: 'destructive' });
    },
  });

  // 0.178 (§168): the rule is the server's (GET /auth/password-policy); the
  // server checks it again and its refusal is what the toast shows.
  const policyQ = useQuery({ queryKey: ['auth', 'password-policy'], queryFn: () => authApi.passwordPolicy().then((r) => r.data.data as PasswordPolicy & { description: string }) });
  const policy: PasswordPolicy = policyQ.data ?? FLOOR_POLICY;
  const breaks = next.length > 0 ? passwordBreaks(next, policy) : [];
  const mismatch = next !== confirm && confirm.length > 0;
  const valid = current.length > 0 && next.length > 0 && breaks.length === 0 && next === confirm;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><KeyRound className="h-4 w-4" /> Change password</CardTitle>
        <CardDescription>You must enter your current password to set a new one.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 max-w-md">
        <div className="space-y-1">
          <Label htmlFor="acct-current-password">Current password</Label>
          <Input id="acct-current-password" type="password" value={current} onChange={e => setCurrent(e.target.value)} autoComplete="current-password" />
        </div>
        <div className="space-y-1">
          <Label htmlFor="acct-new-password">New password</Label>
          <Input id="acct-new-password" type="password" value={next} onChange={e => setNext(e.target.value)} autoComplete="new-password" aria-describedby="acct-password-rule" />
          <p id="acct-password-rule" className="text-xs text-muted-foreground" data-testid="password-rule">{policyQ.data?.description ?? describePolicy(policy)}</p>
          {breaks.length > 0 && <p className="text-xs text-destructive">This password does not meet the rule yet.</p>}
        </div>
        <div className="space-y-1">
          <Label htmlFor="acct-confirm-new-password">Confirm new password</Label>
          <Input id="acct-confirm-new-password" type="password" value={confirm} onChange={e => setConfirm(e.target.value)} autoComplete="new-password" />
          {mismatch && <p className="text-xs text-destructive">Passwords do not match</p>}
        </div>
        <Button onClick={() => mutation.mutate()} disabled={!valid || mutation.isPending}>
          {mutation.isPending ? 'Changing…' : 'Change password'}
        </Button>
      </CardContent>
    </Card>
  );
}

// ─── MFA Tab ─────────────────────────────────────────────────────────────────

function MfaTab() {
  const { toast } = useToast();
  const qc = useQueryClient();

  const { data: status, isLoading } = useQuery({
    queryKey: ['mfa-status'],
    queryFn: () => mfaApi.status().then(r => r.data?.data),
  });

  const [setupData, setSetupData]     = useState<{ qrCodeUrl: string; secret: string; recoveryCodes?: string[] } | null>(null);
  const [setupCode, setSetupCode]     = useState('');
  const [disableCode, setDisableCode] = useState('');
  const [showDisable, setShowDisable] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const mfaEnabled: boolean = status?.enrolled ?? false;

  const beginEnroll = useMutation({
    mutationFn: () => mfaApi.beginEnroll(),
    onSuccess: (res) => setSetupData(res.data?.data),
    onError: () => toast({ title: 'Failed to start MFA setup', variant: 'destructive' }),
  });

  const confirmEnroll = useMutation({
    mutationFn: () => mfaApi.confirmEnroll(setupCode),
    onSuccess: (res) => {
      const codes: string[] = res.data?.data?.recoveryCodes ?? [];
      setRecoveryCodes(codes);
      setSetupData(null);
      setSetupCode('');
      qc.invalidateQueries({ queryKey: ['mfa-status'] });
      toast({ title: 'Two-factor authentication enabled' });
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Invalid code';
      toast({ title: 'Error', description: msg, variant: 'destructive' });
    },
  });

  const disableMutation = useMutation({
    mutationFn: () => mfaApi.disable(disableCode),
    onSuccess: () => {
      setShowDisable(false); setDisableCode('');
      // Turning 2FA off ends every session on the account, this one included.
      toast({ title: 'Two-factor authentication disabled', description: 'Sign in again to continue.' });
      setTimeout(() => { window.location.assign(new URL('/login', window.location.origin).toString()); }, 1200);
    },
    onError: (e: unknown) => {
      const msg = (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'Invalid code';
      toast({ title: 'Error', description: msg, variant: 'destructive' });
    },
  });

  function copyCode(code: string, idx: number) {
    navigator.clipboard.writeText(code);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 2000);
  }

  if (isLoading) return <p className="text-sm text-muted-foreground">Loading…</p>;

  // Recovery codes display after enrollment
  if (recoveryCodes) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-status-success"><ShieldCheck className="h-4 w-4" /> 2FA Enabled — Save Your Recovery Codes</CardTitle>
          <CardDescription>
            These codes can be used to access your account if you lose your authenticator. Each code can only be used once. Store them somewhere safe.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-2 gap-2 font-mono text-sm">
            {recoveryCodes.map((code, i) => (
              <div key={i} className="flex items-center justify-between bg-muted rounded px-3 py-1.5">
                <span className="tracking-wider">{code}</span>
                <button onClick={() => copyCode(code, i)} className="ml-2 text-muted-foreground hover:text-foreground">
                  {copiedIdx === i ? <Check className="h-3 w-3 text-status-success" /> : <Copy className="h-3 w-3" />}
                </button>
              </div>
            ))}
          </div>
          <Button onClick={() => setRecoveryCodes(null)}>Done</Button>
        </CardContent>
      </Card>
    );
  }

  // Setup flow
  if (setupData) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>Set up authenticator app</CardTitle>
          <CardDescription id="acct-setup-help">Scan the QR code with your authenticator app (Google Authenticator, Authy, etc.), then enter the 6-digit code to confirm.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 max-w-sm">
          {setupData.qrCodeUrl && (
            <div className="flex justify-center">
              <Image src={setupData.qrCodeUrl} alt="TOTP QR Code" width={180} height={180} className="rounded border" />
            </div>
          )}
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">Or enter manually:</Label>
            <code className="block text-xs bg-muted px-2 py-1.5 rounded break-all">{setupData.secret}</code>
          </div>
          <div className="space-y-1">
            <Label htmlFor="acct-verification-code">Verification code</Label>
            <Input id="acct-verification-code" inputMode="numeric" autoComplete="one-time-code" autoFocus aria-describedby="acct-setup-help"
              maxLength={6}
              value={setupCode}
              onChange={e => setSetupCode(e.target.value.replace(/\D/g, ''))}
              placeholder="000000"
              className="font-mono tracking-widest text-center text-lg"
            />
          </div>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => setSetupData(null)}>Cancel</Button>
            <Button
              onClick={() => confirmEnroll.mutate()}
              disabled={setupCode.length !== 6 || confirmEnroll.isPending}>
              {confirmEnroll.isPending ? 'Verifying…' : 'Enable 2FA'}
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  // Current status
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {mfaEnabled
            ? <><ShieldCheck className="h-4 w-4 text-status-success" /> Two-Factor Authentication</>
            : <><ShieldOff className="h-4 w-4 text-muted-foreground" /> Two-Factor Authentication</>}
        </CardTitle>
        <CardDescription>
          {mfaEnabled
            ? 'Your account is protected with an authenticator app.'
            : 'Add an extra layer of security to your account.'}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {mfaEnabled ? (
          <>
            <div className="flex items-center gap-2 text-sm text-status-success font-medium">
              <ShieldCheck className="h-4 w-4" /> 2FA is active
            </div>
            {!showDisable ? (
              <Button variant="outline" className="text-destructive border-destructive/40 hover:bg-destructive/5"
                onClick={() => setShowDisable(true)}>
                Disable 2FA
              </Button>
            ) : (
              <div className="space-y-3 p-3 border rounded bg-muted/30">
                <p className="text-sm font-medium">Enter your authenticator code to disable 2FA:</p>
                <Input
                  maxLength={6}
                  value={disableCode}
                  onChange={e => setDisableCode(e.target.value.replace(/\D/g, ''))}
                  placeholder="000000"
                  className="font-mono tracking-widest text-center text-lg max-w-[140px]"
                />
                <div className="flex gap-2">
                  <Button variant="outline" size="sm" onClick={() => { setShowDisable(false); setDisableCode(''); }}>Cancel</Button>
                  <Button variant="destructive" size="sm"
                    onClick={() => disableMutation.mutate()}
                    disabled={disableCode.length !== 6 || disableMutation.isPending}>
                    {disableMutation.isPending ? 'Disabling…' : 'Confirm disable'}
                  </Button>
                </div>
              </div>
            )}
          </>
        ) : (
          <Button onClick={() => beginEnroll.mutate()} disabled={beginEnroll.isPending}>
            {beginEnroll.isPending ? 'Starting…' : 'Enable 2FA'}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Passkeys Tab ────────────────────────────────────────────────────────────

interface PasskeyRow { id: string; name: string | null; createdAt: string; lastUsedAt: string | null; approvalFingerprint: string | null; approvalExport: string | null }

const noSubscribe = () => () => {};

function PasskeysTab() {
  const { toast } = useToast();
  const qc = useQueryClient();
  // false on the server and the first client render, so hydration matches.
  const supported = useSyncExternalStore(noSubscribe, passkeysSupported, () => false);
  const [name, setName] = useState('');
  const [removing, setRemoving] = useState<PasskeyRow | null>(null);

  const { data: passkeys = [], isLoading } = useQuery<PasskeyRow[]>({
    queryKey: ['passkeys'],
    queryFn: () => passkeysApi.list().then((r) => r.data?.data ?? []),
  });

  const add = useMutation({
    mutationFn: async () => {
      const opts = (await passkeysApi.registerOptions()).data?.data;
      const response = await createPasskey(opts);
      return passkeysApi.register(response, name.trim() || undefined);
    },
    onSuccess: () => {
      setName('');
      qc.invalidateQueries({ queryKey: ['passkeys'] });
      toast({ title: 'Passkey added' });
    },
    onError: (e: unknown) => toast({ title: 'Passkey not added', description: errorMessage(e), variant: 'destructive' }),
  });

  const remove = useMutation({
    mutationFn: (id: string) => passkeysApi.remove(id),
    onSuccess: () => {
      setRemoving(null);
      qc.invalidateQueries({ queryKey: ['passkeys'] });
      toast({ title: 'Passkey removed' });
    },
    onError: (e: unknown) => toast({ title: 'Could not remove passkey', description: errorMessage(e), variant: 'destructive' }),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Fingerprint className="h-4 w-4" /> Passkeys</CardTitle>
        <CardDescription>
          Sign in with your device&apos;s fingerprint, face, PIN or a security key instead of a password.
          A passkey that verifies you counts as two-factor authentication. Your password keeps working.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : passkeys.length === 0 ? (
          <p className="text-sm text-muted-foreground">You have no passkeys.</p>
        ) : (
          <ul className="divide-y rounded-md border">
            {passkeys.map((p) => (
              <li key={p.id} className="flex items-center justify-between gap-3 px-3 py-2">
                <div className="min-w-0">
                  <p className="text-sm font-medium truncate">{p.name || 'Unnamed passkey'}</p>
                  <p className="text-xs text-muted-foreground">
                    Added {formatDate(p.createdAt)} · {p.lastUsedAt ? `last used ${formatDate(p.lastUsedAt)}` : 'never used'}
                  </p>
                  {/* For the approval roster (v0.26). The operator adds this
                      passkey to the approval signer only after you read this
                      fingerprint back to them from YOUR screen. Public data. */}
                  {p.approvalFingerprint && (
                    <details className="mt-1">
                      <summary className="text-xs text-muted-foreground cursor-pointer">
                        Approval fingerprint <span className="font-mono text-foreground">{p.approvalFingerprint}</span>
                      </summary>
                      <p className="text-xs text-muted-foreground mt-1">
                        To approve actions, give the operator the export below and read this fingerprint to them yourself. It holds only your passkey&apos;s public key. It works on the approval signer only when the signer uses this site&apos;s passkey domain; if your operator sends you an enrolment code instead, create your approval passkey on the signer&apos;s own page.
                      </p>
                      <div className="flex items-center gap-2 mt-1">
                        <code className="text-xs break-all bg-muted rounded px-1.5 py-1 max-w-md">{p.approvalExport}</code>
                        <Button variant="outline" size="sm" onClick={() => { void navigator.clipboard?.writeText(p.approvalExport ?? ''); }}>Copy</Button>
                      </div>
                    </details>
                  )}
                </div>
                <Button variant="outline" size="sm" className="text-destructive border-destructive/40 hover:bg-destructive/5"
                  onClick={() => setRemoving(p)}>
                  Remove
                </Button>
              </li>
            ))}
          </ul>
        )}

        {supported ? (
          <div className="flex flex-wrap items-end gap-2 max-w-md">
            <div className="space-y-1 flex-1 min-w-[180px]">
              <Label htmlFor="passkey-name">Name (optional)</Label>
              <Input id="passkey-name" value={name} maxLength={60} placeholder="e.g. Work laptop"
                onChange={(e) => setName(e.target.value)} />
            </div>
            <Button onClick={() => add.mutate()} disabled={add.isPending}>
              {add.isPending ? 'Waiting for passkey…' : 'Add passkey'}
            </Button>
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">
            This browser does not support passkeys, so one cannot be added here. Try a current version of Chrome, Edge, Firefox or Safari.
          </p>
        )}
      </CardContent>

      <ConfirmDialog
        open={!!removing}
        onOpenChange={(o) => { if (!o) setRemoving(null); }}
        title="Remove passkey?"
        description={`“${removing?.name || 'Unnamed passkey'}” will no longer sign you in. You can still sign in with your password.`}
        confirmLabel="Remove"
        destructive
        loading={remove.isPending}
        onConfirm={() => removing && remove.mutate(removing.id)}
      />
    </Card>
  );
}

// ─── Single sign-on Tab ──────────────────────────────────────────────────────

interface IdentityRow {
  id: string; email: string | null; linkedAt: string; lastLoginAt: string | null;
  provider: { id: string; name: string; enabled: boolean };
}

function SsoTab() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [unlinking, setUnlinking] = useState<IdentityRow | null>(null);
  const [linkingId, setLinkingId] = useState<string | null>(null);

  const { data: identities = [], isLoading } = useQuery<IdentityRow[]>({
    queryKey: ['sso-identities'],
    queryFn: () => ssoApi.identities().then((r) => r.data?.data ?? []),
  });
  const { data: providers = [] } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['sso-providers-public'],
    queryFn: () => ssoApi.providers().then((r) => r.data?.data ?? []),
  });

  // 0.59: the account's sign-in mode (its strictest business, or staff).
  const { data: mode } = useQuery<{ mode: 'off' | 'optional' | 'required' }>({
    queryKey: ['sso-mode'],
    queryFn: () => ssoApi.mode().then((r) => r.data?.data),
  });

  const linkedProviderIds = new Set(identities.map((i) => i.provider.id));
  const linkable = providers.filter((p) => !linkedProviderIds.has(p.id));

  async function link(id: string) {
    setLinkingId(id);
    try {
      const res = await ssoApi.link(id, '/account');
      const url = res.data?.data?.url;
      if (!url) throw new Error('The server did not return a sign-in address');
      window.location.href = url;
    } catch (e) {
      setLinkingId(null);
      toast({ title: 'Could not start linking', description: errorMessage(e), variant: 'destructive' });
    }
  }

  const unlink = useMutation({
    mutationFn: (id: string) => ssoApi.unlink(id),
    onSuccess: () => {
      setUnlinking(null);
      qc.invalidateQueries({ queryKey: ['sso-identities'] });
      toast({ title: 'Identity unlinked' });
    },
    onError: (e: unknown) => toast({ title: 'Could not unlink', description: errorMessage(e), variant: 'destructive' }),
  });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Link2 className="h-4 w-4" /> Single sign-on</CardTitle>
        <CardDescription>
          Link an identity from your organisation&apos;s sign-in provider so you can use it here.
          The link is made only by signing in at the provider from this page — never by matching email addresses.
          {mode?.mode === 'required'
            ? ' Your organization requires single sign-on: once an identity is linked, you sign in only through the provider.'
            : ' Your password keeps working either way.'}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!isLoading && identities.length === 0 && (mode?.mode === 'optional' || mode?.mode === 'required') && (
          <p role="status" className="rounded-md border border-primary/30 bg-primary/5 px-3 py-2 text-sm" data-testid="sso-link-prompt">
            Your organization {mode.mode === 'required' ? 'requires' : 'uses'} single sign-on. Link your identity below
            {mode.mode === 'required' ? '; until you do, your password still works.' : '.'}
          </p>
        )}
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : identities.length === 0 ? (
          <p className="text-sm text-muted-foreground">No identities are linked to your account.</p>
        ) : (
          <ul className="divide-y rounded-md border">
            {identities.map((i) => (
              <li key={i.id} className="flex items-center justify-between gap-3 px-3 py-2">
                <div className="min-w-0">
                  <p className="text-sm font-medium truncate">
                    {i.provider.name}
                    {!i.provider.enabled && <span className="ml-2 text-xs font-normal text-muted-foreground">(provider currently disabled)</span>}
                  </p>
                  <p className="text-xs text-muted-foreground truncate">
                    {i.email ? `${i.email} · ` : ''}Linked {formatDate(i.linkedAt)} · {i.lastLoginAt ? `last sign-in ${formatDate(i.lastLoginAt)}` : 'not used to sign in yet'}
                  </p>
                </div>
                <Button variant="outline" size="sm" className="text-destructive border-destructive/40 hover:bg-destructive/5"
                  onClick={() => setUnlinking(i)}>
                  Unlink
                </Button>
              </li>
            ))}
          </ul>
        )}

        {linkable.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {linkable.map((p) => (
              <Button key={p.id} variant="outline" onClick={() => link(p.id)} disabled={linkingId !== null}>
                <Link2 className="h-4 w-4 mr-2" />
                {linkingId === p.id ? 'Redirecting…' : `Link ${p.name}`}
              </Button>
            ))}
          </div>
        )}
        {providers.length === 0 && (
          <p className="text-sm text-muted-foreground">No sign-in providers are enabled on this server.</p>
        )}
      </CardContent>

      <ConfirmDialog
        open={!!unlinking}
        onOpenChange={(o) => { if (!o) setUnlinking(null); }}
        title="Unlink identity?"
        description={`You will no longer be able to sign in with ${unlinking?.provider.name ?? 'this provider'} until you link it again. Your password and passkeys are not affected.`}
        confirmLabel="Unlink"
        destructive
        loading={unlink.isPending}
        onConfirm={() => unlinking && unlink.mutate(unlinking.id)}
      />
    </Card>
  );
}

// ─── Page ────────────────────────────────────────────────────────────────────

function AccountTabs() {
  const params = useSearchParams();
  const router = useRouter();
  const linked = params.get('sso') === 'linked';
  const ssoError = ssoErrorMessage(params.get('sso_error'));
  const dismiss = () => router.replace('/account');

  return (
    <>
      {linked && (
        <div role="status" className="flex items-start gap-2 rounded-md border border-status-success-base/40 bg-status-success-soft px-3 py-2 text-sm text-status-success">
          <CheckCircle2 className="h-4 w-4 mt-0.5 shrink-0" />
          <span className="flex-1">The identity was linked to your account. You can now sign in with that provider.</span>
          <button onClick={dismiss} aria-label="Dismiss" className="opacity-70 hover:opacity-100"><X className="h-4 w-4" /></button>
        </div>
      )}
      {ssoError && (
        <div role="alert" className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
          <span className="flex-1">{ssoError}</span>
          <button onClick={dismiss} aria-label="Dismiss" className="opacity-70 hover:opacity-100"><X className="h-4 w-4" /></button>
        </div>
      )}
      <Tabs defaultValue={linked || ssoError ? 'sso' : 'profile'} className="space-y-4">
        <TabsList>
          <TabsTrigger value="profile">Profile</TabsTrigger>
          <TabsTrigger value="password">Password</TabsTrigger>
          <TabsTrigger value="2fa">Two-Factor Auth</TabsTrigger>
          <TabsTrigger value="passkeys">Passkeys</TabsTrigger>
          <TabsTrigger value="sso">Single sign-on</TabsTrigger>
        </TabsList>
        <TabsContent value="profile"><ProfileTab /></TabsContent>
        <TabsContent value="password"><PasswordTab /></TabsContent>
        <TabsContent value="2fa"><MfaTab /></TabsContent>
        <TabsContent value="passkeys"><PasskeysTab /></TabsContent>
        <TabsContent value="sso"><SsoTab /></TabsContent>
      </Tabs>
    </>
  );
}

export default function AccountPage() {
  return (
    <div className="p-6 space-y-6">
      <PageHeader title="My account" description="Manage your profile, password, and security" />
      <Suspense fallback={<p className="text-sm text-muted-foreground">Loading…</p>}>
        <AccountTabs />
      </Suspense>
    </div>
  );
}

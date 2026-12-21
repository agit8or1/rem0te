'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy, Link2, Loader2 } from 'lucide-react';
import { supportInvitationsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';
import { formatDate } from '@/lib/utils';

type InvitationStatus = 'CREATED' | 'OPENED' | 'USED' | 'EXPIRED' | 'REVOKED';
interface Invitation {
  id: string;
  status: InvitationStatus;
  customerName: string;
  createdBy: { id: string; name: string; email: string };
  contactName: string | null;
  note: string | null;
  createdAt: string;
  expiresAt: string;
  usedAt: string | null;
  rustdeskId: string | null;
  canConnect: boolean;
  canRevoke: boolean;
  /**
   * 0.246.1 (§245): why, by whom and when, for a revoked one; null otherwise.
   * `reasonText` is null for a row revoked before 0.246.1 (no reason recorded),
   * and `by` is null when that is not known either. `by.text` is a name only
   * where this viewer already sees that person, else "an administrator" or
   * "the system".
   */
  revocation: {
    reason: 'manual' | 'offboarding' | 'access_lost' | null;
    trigger: string | null;
    reasonText: string | null;
    by: { kind: 'you' | 'maker' | 'person' | 'administrator' | 'system'; name: string | null; text: string } | null;
    at: string | null;
  } | null;
}

// 0.246.1: the table's ScrollRegion scrolls (overflow-x-auto); before, it
// pushed the whole page sideways at 375 px.

/** "By an administrator, <when>.": who and when, the way the offboarding case states each step. */
function revokedByLine(r: NonNullable<Invitation['revocation']>): string | null {
  const when = r.at ? formatDate(r.at) : null;
  if (r.by) return when ? `By ${r.by.text}, ${when}.` : `By ${r.by.text}.`;
  return when ? `${when}.` : null;
}

const STATUS: Record<InvitationStatus, { tone: Tone; label: string }> = {
  CREATED: { tone: 'pending', label: 'Created' },
  OPENED: { tone: 'info', label: 'Opened' },
  USED: { tone: 'success', label: 'Used' },
  EXPIRED: { tone: 'unknown', label: 'Expired' },
  REVOKED: { tone: 'neutral', label: 'Revoked' },
};
const EXPIRY_CHOICES = [15, 30, 60, 120] as const;

type ApiError = { response?: { data?: { message?: string | string[] } } };
const msg = (e: unknown, fallback: string) => {
  const m = (e as ApiError)?.response?.data?.message;
  return (Array.isArray(m) ? m.join(' ') : m) ?? fallback;
};

/**
 * Support invitations (0.241, §237), the technician's side of the Quick
 * Connect page: make a single-use link, see where each one is, revoke one,
 * and connect with the ID a person sent back. Connect is the normal Quick
 * Connect launch: RustDesk on the person's screen asks them to accept.
 */
export function SupportInvitationsCard() {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const asks = useAsks('support.invitation');
  const [minutes, setMinutes] = useState<number>(30);
  const [contactName, setContactName] = useState('');
  const [note, setNote] = useState('');
  const [made, setMade] = useState<{ url: string; expiresAt: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [passwords, setPasswords] = useState<Record<string, string>>({});

  const { data: rows, isError } = useQuery<Invitation[]>({
    queryKey: ['support-invitations'],
    queryFn: () => supportInvitationsApi.list().then((r) => r.data?.data),
    refetchInterval: 15_000,
    retry: false,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['support-invitations'] });

  const create = useMutation({
    mutationFn: () => supportInvitationsApi.create({
      expiresInMinutes: minutes,
      ...(contactName.trim() ? { contactName: contactName.trim() } : {}),
      ...(note.trim() ? { note: note.trim() } : {}),
    }).then((r) => r.data?.data as { path: string; expiresAt: string }),
    onSuccess: (d) => {
      // Shown once: the server keeps only a digest of the token.
      setMade({ url: `${window.location.origin}${d.path}`, expiresAt: d.expiresAt });
      setCopied(false);
      setContactName(''); setNote('');
      refresh();
    },
    onError: (e) => toast({ title: 'Invitation not made', description: msg(e, 'It was refused.'), variant: 'destructive' }),
  });

  const revoke = useMutation({
    mutationFn: (id: string) => supportInvitationsApi.revoke(id),
    onSuccess: () => { refresh(); toast({ title: 'Invitation revoked', description: 'The link no longer works, and its ID can no longer be connected to from here.' }); },
    onError: (e) => toast({ title: 'Not revoked', description: msg(e, 'It was refused.'), variant: 'destructive' }),
  });

  const connect = useMutation({
    mutationFn: (id: string) => supportInvitationsApi.connect(id, passwords[id] || undefined).then((r) => r.data?.data as { rustdeskId: string; password: string | null }),
    onSuccess: (d, id) => {
      // The normal Quick Connect launch. With no password, RustDesk on the
      // person's screen asks them to accept; a password read out is handed
      // straight to RustDesk and dropped.
      const q = d.password ? `?password=${encodeURIComponent(d.password)}` : '';
      window.location.href = `rustdesk://connection/new/${d.rustdeskId}${q}`;
      setPasswords((p) => ({ ...p, [id]: '' }));
      qc.invalidateQueries({ queryKey: ['quick-connect', 'sessions'] });
      toast({ title: 'Opening RustDesk…', description: `The person must accept on their screen. Nothing has confirmed a connection yet.` });
    },
    onError: (e) => toast({ title: 'Could not connect', description: msg(e, 'It was refused.'), variant: 'destructive' }),
  });

  async function copy() {
    if (!made) return;
    try { await navigator.clipboard.writeText(made.url); setCopied(true); } catch { /* the field can be selected instead */ }
  }

  return (
    <Card data-testid="support-invitations">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <Link2 className="h-4 w-4 text-primary" aria-hidden="true" /> Support invitations
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          A single-use link for someone with no Rem0te agent. They open it, run RustDesk, and send you the ID it shows.
          When you connect, RustDesk on their screen asks them to accept, and they can disconnect at any time.
        </p>

        <div className="grid gap-3 sm:grid-cols-3">
          <div className="space-y-1.5">
            <Label htmlFor="inv-expiry">Link expires after</Label>
            <select
              id="inv-expiry"
              className="h-9 w-full rounded-md border bg-background px-2 text-sm"
              value={minutes}
              onChange={(e) => setMinutes(Number(e.target.value))}
            >
              {EXPIRY_CHOICES.map((m) => <option key={m} value={m}>{m < 60 ? `${m} minutes` : `${m / 60} hour${m > 60 ? 's' : ''}`}</option>)}
            </select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="inv-contact">Who is it for? (optional)</Label>
            <Input id="inv-contact" maxLength={120} value={contactName} onChange={(e) => setContactName(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="inv-note">Note for you (optional)</Label>
            <Input id="inv-note" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
        </div>
        <Button onClick={() => create.mutate()} disabled={create.isPending}>
          {create.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />}
          Make an invitation{reauthSuffix(asks)}
        </Button>

        {made && (
          <div className="space-y-2 rounded-md border bg-muted/40 p-3" data-testid="invitation-link">
            <Label htmlFor="inv-link">Send this link to the person. It is shown only now, works once, and expires {formatDate(made.expiresAt)}.</Label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input id="inv-link" readOnly value={made.url} className="font-mono text-xs" onFocus={(e) => e.currentTarget.select()} />
              <Button type="button" variant="outline" onClick={copy}>
                <Copy className="mr-2 h-4 w-4" aria-hidden="true" />{copied ? 'Copied' : 'Copy'}
              </Button>
            </div>
          </div>
        )}

        {isError ? (
          <p className="text-sm text-muted-foreground">Invitations could not be loaded.</p>
        ) : !rows?.length ? (
          <p className="text-sm text-muted-foreground">No invitations yet.</p>
        ) : (
          <ScrollRegion label="Support invitations" className="relative overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b text-left text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  <th className="px-3 py-2 font-medium">Status</th>
                  <th className="px-3 py-2 font-medium">For</th>
                  <th className="px-3 py-2 font-medium">Made by</th>
                  <th className="px-3 py-2 font-medium">Expires</th>
                  <th className="px-3 py-2 font-medium">Remote ID</th>
                  <th className="px-3 py-2 font-medium"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {rows.map((r) => (
                  <tr key={r.id} data-invitation-status={r.status}>
                    <td className="px-3 py-2">
                      <StatusBadge tone={STATUS[r.status].tone} label={STATUS[r.status].label} />
                      {r.status === 'REVOKED' && r.revocation && (
                        <div className="mt-1 max-w-xs space-y-0.5 text-xs text-muted-foreground" data-testid="invitation-revocation" data-revoke-reason={r.revocation.reason ?? 'none'}>
                          {r.revocation.reasonText && <p>{r.revocation.reasonText}</p>}
                          {revokedByLine(r.revocation) && <p>{revokedByLine(r.revocation)}</p>}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2">{r.contactName ?? '—'}<div className="text-xs text-muted-foreground">{r.customerName}</div></td>
                    <td className="px-3 py-2">{r.createdBy.name}</td>
                    <td className="px-3 py-2 text-muted-foreground">{formatDate(r.expiresAt)}</td>
                    <td className="px-3 py-2 font-mono">{r.rustdeskId ?? '—'}</td>
                    <td className="px-3 py-2">
                      <div className="flex flex-wrap items-center justify-end gap-2">
                        {r.canConnect && (
                          <>
                            <Input
                              aria-label={`Password for ${r.rustdeskId}, only if the person read it out`}
                              type="password" autoComplete="off" placeholder="Password (optional)"
                              className="h-8 w-40 text-xs"
                              value={passwords[r.id] ?? ''}
                              onChange={(e) => setPasswords((p) => ({ ...p, [r.id]: e.target.value }))}
                            />
                            <Button size="sm" onClick={() => connect.mutate(r.id)} disabled={connect.isPending}>Connect</Button>
                          </>
                        )}
                        {r.canRevoke && (
                          <Button size="sm" variant="outline" disabled={revoke.isPending} onClick={async () => {
                            const ok = await confirmAsk({
                              title: 'Revoke this invitation?',
                              description: r.status === 'USED'
                                ? 'You will no longer be able to connect with the ID it carries from here. A RustDesk session already open is not ended: close it in RustDesk.'
                                : 'The link stops working at once.',
                              confirmLabel: 'Revoke', destructive: true,
                            });
                            if (ok) revoke.mutate(r.id);
                          }}>Revoke</Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
      </CardContent>
    </Card>
  );
}

'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { aiApi, type AiCustomerPolicyView, type AiLocalEndpoint } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { apiError } from '@/components/security-controls/shared';
import { useConfirm } from '@/components/providers/confirm-provider';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';

/**
 * Administration → AI (0.263, §266): local AI endpoints and AI per customer.
 * Platform Admin only (the page and the API's class guard).
 *
 * Local endpoints: the only private or loopback addresses a provider's base
 * URL may use (Ollama, or an OpenAI-compatible vLLM / LM Studio). Exact
 * scheme, host and port; a name lists the addresses it may resolve to.
 * Cloud metadata, link-local and 0.0.0.0 are refused by the server whatever
 * is typed here.
 *
 * Customers: AI on or off per customer, or inherit the MSP default. Drawn
 * only once a provider is configured (standalone rule: nothing that cannot
 * work is drawn).
 */

export function LocalEndpointsCard() {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const askAdd = useAsks('ai.settings');
  const [url, setUrl] = useState('');
  const [addresses, setAddresses] = useState('');
  const [label, setLabel] = useState('');
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const { data, error } = useQuery<AiLocalEndpoint[]>({ queryKey: ['ai-local-endpoints'], queryFn: () => aiApi.localEndpoints().then((r) => r.data.data), retry: false });
  const refresh = () => { qc.invalidateQueries({ queryKey: ['ai-local-endpoints'] }); qc.invalidateQueries({ queryKey: ['ai-settings'] }); qc.invalidateQueries({ queryKey: ['ai-status'] }); };
  const add = useMutation({
    mutationFn: () => aiApi.addLocalEndpoint({ url: url.trim(), label: label.trim(), ...(addresses.trim() ? { addresses: addresses.split(/[\s,]+/).filter(Boolean) } : {}) }),
    onSuccess: () => { setNotice({ ok: true, text: 'Server listed.' }); setUrl(''); setAddresses(''); setLabel(''); refresh(); },
    onError: (e) => setNotice({ ok: false, text: apiError(e).message }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => aiApi.removeLocalEndpoint(id),
    onSuccess: () => { setNotice({ ok: true, text: 'Server removed.' }); refresh(); },
    onError: (e) => setNotice({ ok: false, text: apiError(e).message }),
  });
  const ask = async (e: AiLocalEndpoint) => {
    const ok = await confirmAsk({
      title: `Remove ${e.origin}?`,
      description: e.inUse ? 'The AI provider uses this server. Ask AI stops working until it is listed again or the provider is changed.' : 'A provider can no longer be saved on this address.',
      confirmLabel: 'Remove', destructive: true,
    });
    if (ok) remove.mutate(e.id);
  };
  return (
    <Card data-testid="ai-local-endpoints">
      <CardHeader><CardTitle className="text-sm">Local AI servers</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          A self-hosted model (Ollama, vLLM, LM Studio) on this server or your own network. A provider&apos;s base URL may use a private or
          loopback address only if it is listed here, with the same scheme, address and port. Each call is resolved again and sent only to
          an address listed for it. Cloud metadata, link-local and 0.0.0.0 addresses are always refused. Adding and removing are audited.
        </p>
        {notice && <p role="status" className={`rounded-md border p-2 text-xs ${notice.ok ? 'border-status-success-base/40 bg-status-success-soft text-status-success' : 'border-destructive/40 bg-destructive/10 text-status-critical'}`}>{notice.text}</p>}
        {error ? <p className="text-xs text-muted-foreground">{apiError(error).message}</p> : null}
        {data && data.length === 0 && <p className="text-xs text-muted-foreground">No local AI servers are listed.</p>}
        {data && data.length > 0 && (
          <ul className="divide-y rounded-md border" aria-label="Listed local AI servers">
            {data.map((e) => (
              <li key={e.id} className="flex flex-wrap items-center gap-2 p-2">
                <span className="font-medium">{e.label}</span>
                <span className="font-mono text-xs">{e.origin}</span>
                <span className="text-xs text-muted-foreground">resolves only to {e.addresses.join(', ')}</span>
                {e.inUse && <StatusBadge tone="info" label="in use" />}
                <Button size="sm" variant="outline" className="ml-auto h-7 px-2 text-xs" disabled={remove.isPending} onClick={() => void ask(e)} aria-label={`Remove ${e.origin}`}>Remove</Button>
              </li>
            ))}
          </ul>
        )}
        <div className="grid gap-3 md:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor="ai-local-url">Server address</Label>
            <Input id="ai-local-url" className="font-mono" placeholder="http://10.0.0.5:11434" value={url} onChange={(e) => setUrl(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="ai-local-addresses">Addresses (for a name)</Label>
            <Input id="ai-local-addresses" className="font-mono" placeholder="10.0.0.5" value={addresses} onChange={(e) => setAddresses(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="ai-local-label">Name</Label>
            <Input id="ai-local-label" placeholder="GPU server" value={label} onChange={(e) => setLabel(e.target.value)} />
          </div>
        </div>
        <p className="text-xs text-muted-foreground">A server given by IP address lists only that address. One given by name lists the addresses it may resolve to; any other answer is refused.</p>
        <Button disabled={add.isPending || !url.trim() || !label.trim()} onClick={() => add.mutate()}>{`List server${reauthSuffix(askAdd)}`}</Button>
      </CardContent>
    </Card>
  );
}

export function CustomerAiPolicyCard() {
  const qc = useQueryClient();
  const askOn = useAsks('ai.settings');
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const [filter, setFilter] = useState('');
  const { data, error } = useQuery<AiCustomerPolicyView>({ queryKey: ['ai-customer-policy'], queryFn: () => aiApi.customerPolicy().then((r) => r.data.data), retry: false });
  const done = (text: string) => { setNotice({ ok: true, text }); qc.invalidateQueries({ queryKey: ['ai-customer-policy'] }); qc.invalidateQueries({ queryKey: ['ai-settings'] }); };
  const fail = (e: unknown) => setNotice({ ok: false, text: apiError(e).message });
  const setDefault = useMutation({ mutationFn: (v: boolean) => aiApi.setCustomerDefault(v), onSuccess: () => done('Default saved.'), onError: fail });
  const setOne = useMutation({ mutationFn: ({ id, v }: { id: string; v: boolean | null }) => aiApi.setCustomerPolicy(id, v), onSuccess: () => done('Customer setting saved.'), onError: fail });
  if (!data || !data.configured) return error ? <p className="text-xs text-muted-foreground">{apiError(error).message}</p> : null;
  const shown = data.customers.filter((c) => !filter.trim() || c.name.toLowerCase().includes(filter.trim().toLowerCase()));
  const valueOf = (s: boolean | null) => (s === null ? 'inherit' : s ? 'on' : 'off');
  return (
    <Card data-testid="ai-customer-policy">
      <CardHeader><CardTitle className="text-sm">Customers</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          AI on or off for each customer. With AI off, nothing about that customer&apos;s devices or tickets is sent to any AI: Ask AI and the
          device summary are refused with the reason, and tickets carry no AI text. Switching AI on asks you to confirm it is you; switching it off never does.
        </p>
        {notice && <p role="status" className={`rounded-md border p-2 text-xs ${notice.ok ? 'border-status-success-base/40 bg-status-success-soft text-status-success' : 'border-destructive/40 bg-destructive/10 text-status-critical'}`}>{notice.text}</p>}
        <div className="flex flex-wrap items-center gap-2">
          <Label htmlFor="ai-customer-default">Default for customers without their own setting</Label>
          <select id="ai-customer-default" className="rounded-md border bg-background p-1.5" value={data.customerDefault ? 'on' : 'off'} disabled={setDefault.isPending}
            onChange={(e) => setDefault.mutate(e.target.value === 'on')}>
            <option value="on">{`On${reauthSuffix(askOn)}`}</option>
            <option value="off">Off</option>
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="ai-customer-filter">Find a customer</Label>
          <Input id="ai-customer-filter" className="md:w-80" value={filter} onChange={(e) => setFilter(e.target.value)} />
        </div>
        {data.customers.length === 0 ? <p className="text-xs text-muted-foreground">No customers yet.</p> : (
          <ScrollRegion label="Customers and their AI setting" className="max-h-96 overflow-y-auto rounded-md border">
            <table className="w-full text-sm">
              <thead><tr className="border-b text-left text-xs text-muted-foreground"><th className="p-2 font-medium">Customer</th><th className="p-2 font-medium">Setting</th><th className="p-2 font-medium">AI</th></tr></thead>
              <tbody>
                {shown.map((c) => (
                  <tr key={c.id} className="border-b last:border-0">
                    <td className="p-2">{c.name}</td>
                    <td className="p-2">
                      <select aria-label={`AI setting for ${c.name}`} className="rounded-md border bg-background p-1" value={valueOf(c.setting)} disabled={setOne.isPending}
                        onChange={(e) => setOne.mutate({ id: c.id, v: e.target.value === 'inherit' ? null : e.target.value === 'on' })}>
                        <option value="inherit">{`Default (${data.customerDefault ? 'on' : 'off'})`}</option>
                        <option value="on">On</option>
                        <option value="off">Off</option>
                      </select>
                    </td>
                    <td className="p-2"><StatusBadge tone={c.effective ? 'success' : 'neutral'} label={c.effective ? 'AI on' : 'AI off'} /></td>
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

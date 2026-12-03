'use client';

/**
 * KB and CVE references (0.118, §112).
 *
 * `PatchRefs` turns an update's KB number and CVE ids into links to
 * Microsoft's support article, the Update Catalog, Microsoft's Security
 * Update Guide and NIST's National Vulnerability Database. The links come
 * only from lib/patch-references.ts (a byte-identical copy of the API's
 * references.ts), each opens in a new tab with rel="noopener noreferrer",
 * and nothing here fetches them.
 *
 * `ReferenceSearchCard` asks which of the caller's computers Windows Update
 * still offers an update carrying a KB or CVE. It reads what the computers
 * last reported, so it says when they reported and how many never did:
 * a computer missing from the list is not proof it is patched.
 */

import { useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { patchingApi } from '@/lib/api-client';
import { cveLinks, kbLinks, parseReference, type ReferenceQuery } from '@/lib/patch-references';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { formatDate } from '@/lib/utils';
import { ExternalLink, Loader2, Search } from 'lucide-react';

function RefLink({ href, label, children }: { href: string; label: string; children: React.ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" title={label} aria-label={label}
      className="inline-flex items-center gap-0.5 text-primary underline-offset-2 hover:underline" data-testid="patch-ref-link">
      {children}<ExternalLink className="h-3 w-3" aria-hidden />
    </a>
  );
}

/** A KB number and CVE ids as links. Shows at most `maxCves`, then how many more. */
export function PatchRefs({ kb, cves, maxCves = 4 }: { kb?: string | null; cves?: string[] | null; maxCves?: number }) {
  const kl = kbLinks(kb);
  const list = (cves ?? []).filter((c) => cveLinks(c).length > 0);
  if (!kl.length && !list.length) return null;
  const shown = list.slice(0, maxCves);
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs" data-testid="patch-refs">
      {kl.length > 0 && <RefLink href={kl[0].href} label={`${kb}: ${kl[0].label}`}>{kb}</RefLink>}
      {kl.length > 1 && <RefLink href={kl[1].href} label={`${kb}: ${kl[1].label}`}>Catalog</RefLink>}
      {shown.map((c) => <RefLink key={c} href={cveLinks(c)[0].href} label={`${c}: ${cveLinks(c)[0].label}`}>{c}</RefLink>)}
      {list.length > shown.length && <span className="text-muted-foreground">and {list.length - shown.length} more CVEs</span>}
    </span>
  );
}

interface Hit { id: string; name: string; business: string | null; checkedAt: string | null }
interface Result {
  query: ReferenceQuery;
  missing: (Hit & { updates: { title: string; kb: string | null; severity: string | null; cves: string[] }[] })[];
  missingMore: boolean;
  installed: Hit[];
  installedMore: boolean;
  notReported: number;
  limit: number;
}

export function ReferenceSearchCard({ businessId }: { businessId?: string }) {
  const [text, setText] = useState('');
  const [asked, setAsked] = useState<string | null>(null);
  const parsed = parseReference(text);
  const { data, isFetching, error } = useQuery({
    queryKey: ['patching', 'references', asked, businessId ?? ''],
    queryFn: async () => (await patchingApi.references(asked as string, businessId)).data.data as Result,
    enabled: !!asked,
  });
  const links = data ? (data.query.kind === 'kb' ? kbLinks(data.query.value) : cveLinks(data.query.value)) : [];
  const err = (error as { response?: { data?: { message?: string } } } | null)?.response?.data?.message;

  return (
    <Card className="mb-4" data-testid="patch-reference-search">
      <CardHeader className="pb-2"><CardTitle className="text-base flex items-center gap-2"><Search className="h-4 w-4" />Find an update by KB or CVE</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (parsed) setAsked(parsed.value); }}>
          <div className="space-y-1">
            <Label htmlFor="patch-reference-q" className="text-xs">KB number or CVE id</Label>
            <Input id="patch-reference-q" className="w-64" placeholder="KB5034441 or CVE-2024-21351" value={text} maxLength={40}
              onChange={(e) => setText(e.target.value)} data-testid="patch-reference-q" />
          </div>
          <Button type="submit" size="sm" disabled={!parsed || isFetching} data-testid="patch-reference-go">
            {isFetching ? <Loader2 className="h-4 w-4 mr-1 animate-spin" /> : null}Search
          </Button>
          {text && !parsed && <span className="text-xs text-status-critical">Enter a KB number (KB5034441) or a CVE id (CVE-2024-21351).</span>}
        </form>
        <p className="text-xs text-muted-foreground">
          From what each device last reported to Windows Update{businessId ? ' for this customer' : ''}. The CVE ids are the ones Microsoft attaches to each update; a device that reported before 0.118 lists none.
        </p>
        {err && <p className="text-xs text-status-critical">{err}</p>}
        {data && (
          <div className="space-y-3" data-testid="patch-reference-result">
            <div className="flex flex-wrap items-center gap-3">
              <strong>{data.query.value}</strong>
              {links.map((l) => <RefLink key={l.href} href={l.href} label={l.label}>{l.label}</RefLink>)}
            </div>
            <section>
              <div className="flex items-center gap-2 mb-1">
                <StatusBadge tone={data.missing.length ? 'warning' : 'neutral'} label={data.missing.length ? 'Still offered' : 'Not offered'} />
                <span className="text-xs text-muted-foreground">
                  {data.missing.length} {data.missing.length === 1 ? 'device' : 'devices'} {data.missingMore ? `(the first ${data.limit})` : ''} still offered an update carrying it
                </span>
              </div>
              {data.missing.length > 0 && (
                <ul className="space-y-1" data-testid="patch-reference-missing">
                  {data.missing.map((m) => (
                    <li key={m.id} className="text-xs">
                      <Link href={`/endpoints/${m.id}?tab=patches`} className="font-medium hover:underline">{m.name}</Link>
                      {m.business && <span className="text-muted-foreground"> · {m.business}</span>}
                      <span className="text-muted-foreground"> · reported {m.checkedAt ? formatDate(m.checkedAt) : 'at an unknown time'}</span>
                      {m.updates.slice(0, 2).map((u, i) => <div key={i} className="pl-3 text-muted-foreground">{u.title}{u.severity ? ` (${u.severity})` : ''}</div>)}
                    </li>
                  ))}
                </ul>
              )}
            </section>
            {data.query.kind === 'kb' && (
              <section>
                <div className="flex items-center gap-2 mb-1">
                  <StatusBadge tone={data.installed.length ? 'success' : 'neutral'} label="Installed" />
                  <span className="text-xs text-muted-foreground">
                    {data.installed.length} {data.installed.length === 1 ? 'device' : 'devices'} {data.installedMore ? `(the first ${data.limit})` : ''} recorded installing it in Windows Update&apos;s history (signed agent only)
                  </span>
                </div>
                {data.installed.length > 0 && (
                  <ul className="flex flex-wrap gap-x-3 gap-y-1 text-xs" data-testid="patch-reference-installed">
                    {data.installed.map((m) => <li key={m.id}><Link href={`/endpoints/${m.id}?tab=patches`} className="hover:underline">{m.name}</Link></li>)}
                  </ul>
                )}
              </section>
            )}
            {data.notReported > 0 && (
              <p className="text-xs" data-testid="patch-reference-unreported">
                <StatusBadge tone="unknown" label="Unknown" />{' '}
                {data.notReported} Windows {data.notReported === 1 ? 'device has' : 'devices have'} never reported Windows Update, so {data.notReported === 1 ? 'it' : 'they'} may need it too.
              </p>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

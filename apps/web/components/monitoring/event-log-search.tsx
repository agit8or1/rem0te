'use client';

import * as React from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Loader2, Search } from 'lucide-react';
import { endpointsApi, eventLogSearchApi, sitesApi, automationApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { ExportButtons, Pager } from '@/components/security/compliance-kit';
import { refusalMessage } from '@/components/endpoints/list/api';
import { formatDate } from '@/lib/utils';
import { useNow } from '@/lib/client-hooks';
import {
  EVENT_LEVELS, EVENT_LOGS, EVENT_RANGES, EVENT_SOURCES, emptyFilters, searchParams, type EventFilters, type EventSearchResult,
} from '@/lib/event-log-search';

/**
 * Central event-log search (0.265, mon.event-log-search, §268): the stored
 * event records of every device the caller may read event logs on, in one
 * search. What is searched is the server's own statement, drawn as sent
 * (`statement`); this file holds no copy of it. Every text in a row came
 * from a device and is rendered as text, never markup.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';
const LEVEL_TONE: Record<string, Tone> = { Critical: 'critical', Error: 'critical', Warning: 'warning', Information: 'info', Verbose: 'neutral', Unknown: 'unknown' };

export function EventLogSearch({ businessId }: { businessId: string }) {
  const [draft, setDraft] = React.useState<EventFilters>(emptyFilters());
  const [applied, setApplied] = React.useState<EventFilters>(emptyFilters());
  const [page, setPage] = React.useState(1);
  // The time range is fixed when a search is run, so paging does not move the window under the reader.
  // Before the first search it is the page's clock (null until hydrated, so nothing is fetched on the server).
  const [ranAt, setRanAt] = React.useState<number | null>(null);
  const clock = useNow(60 * 60_000);
  const now = ranAt ?? clock;

  const sites = useQuery({
    queryKey: ['event-logs', 'sites', businessId],
    enabled: !!businessId,
    queryFn: () => sitesApi.list(businessId).then((r) => ((r.data?.data ?? []) as { id: string; name: string }[])),
  });
  const groups = useQuery({
    queryKey: ['event-logs', 'groups', businessId],
    enabled: !!businessId,
    queryFn: () => automationApi.groups(businessId).then((r) => ((r.data?.data?.groups ?? r.data?.data ?? []) as { id: string; name: string }[])),
  });
  const devices = useQuery({
    queryKey: ['event-logs', 'devices', businessId],
    enabled: !!businessId,
    queryFn: () => endpointsApi.list({ businessId, limit: '200' }).then((r) => ((r.data?.data?.endpoints ?? []) as { id: string; name: string; hostname: string | null }[])),
  });

  const params = now === null ? null : searchParams(businessId, applied, now);
  const q = useQuery({
    queryKey: ['event-logs', 'search', params, page],
    enabled: params !== null,
    // A refusal (a 400 with the server's words, a 403, a 404) is shown as the server said it, in place of results.
    queryFn: async (): Promise<{ result: EventSearchResult | null; refusal: string | null }> => {
      try {
        const r = await eventLogSearchApi.search({ ...params!, page: String(page) });
        return { result: r.data?.data as EventSearchResult, refusal: null };
      } catch (e) {
        return { result: null, refusal: await refusalMessage(e, 'The search failed.') };
      }
    },
    retry: false,
  });
  const refusal = q.data?.refusal ?? null;

  const set = <K extends keyof EventFilters>(k: K, v: EventFilters[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const toggle = (k: 'sources' | 'levels' | 'logs', v: string) => setDraft((d) => ({ ...d, [k]: d[k].includes(v) ? d[k].filter((x) => x !== v) : [...d[k], v] }));
  function run(e?: React.FormEvent) {
    e?.preventDefault();
    setApplied(draft); setPage(1); setRanAt(Date.now());
  }
  function reset() { const f = emptyFilters(); setDraft(f); setApplied(f); setPage(1); setRanAt(Date.now()); }

  const data = q.data?.result ?? null;
  return (
    <div className="space-y-4" data-testid="els">
      {data?.statement && <p className="rounded-md border bg-muted/40 p-3 text-sm" data-testid="els-statement">{data.statement}</p>}

      <form onSubmit={run} className="space-y-3 rounded-md border p-3" data-testid="els-filters" aria-label="Event log search filters">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <Label className="text-xs" htmlFor="els-text">Text in the message or provider</Label>
            <Input id="els-text" value={draft.text} maxLength={200} onChange={(e) => set('text', e.target.value)} placeholder="e.g. failed logon" />
          </div>
          <div>
            <Label className="text-xs" htmlFor="els-event-id">Event ID</Label>
            <Input id="els-event-id" inputMode="numeric" value={draft.eventId} onChange={(e) => set('eventId', e.target.value.replace(/[^0-9]/g, '').slice(0, 10))} />
          </div>
          <div>
            <Label className="text-xs" htmlFor="els-provider">Source (provider)</Label>
            <Input id="els-provider" value={draft.provider} maxLength={128} onChange={(e) => set('provider', e.target.value)} placeholder="e.g. Service Control Manager" />
          </div>
          <div>
            <Label className="text-xs" htmlFor="els-range">Time range</Label>
            <select id="els-range" className={selectClass} value={draft.rangeHours} onChange={(e) => set('rangeHours', Number(e.target.value))}>
              {EVENT_RANGES.map((r) => <option key={r.hours} value={r.hours}>{r.label}</option>)}
            </select>
          </div>
          <div>
            <Label className="text-xs" htmlFor="els-device">Device</Label>
            <select id="els-device" className={selectClass} value={draft.endpointId} onChange={(e) => set('endpointId', e.target.value)}>
              <option value="">Every device</option>
              {(devices.data ?? []).map((d) => <option key={d.id} value={d.id}>{d.hostname || d.name}</option>)}
            </select>
          </div>
          <div>
            <Label className="text-xs" htmlFor="els-site">Site</Label>
            <select id="els-site" className={selectClass} value={draft.siteId} onChange={(e) => set('siteId', e.target.value)}>
              <option value="">Every site</option>
              {(sites.data ?? []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </div>
          <div>
            <Label className="text-xs" htmlFor="els-group">Device group</Label>
            <select id="els-group" className={selectClass} value={draft.groupId} onChange={(e) => set('groupId', e.target.value)}>
              <option value="">Every group</option>
              {(Array.isArray(groups.data) ? groups.data : []).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
            </select>
          </div>
          <div>
            <Label className="text-xs" htmlFor="els-tag">Tag</Label>
            <Input id="els-tag" value={draft.tag} maxLength={64} onChange={(e) => set('tag', e.target.value)} />
          </div>
        </div>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <fieldset className="flex flex-wrap items-center gap-3">
            <legend className="mb-1 text-xs font-medium">Log</legend>
            {EVENT_LOGS.map((l) => (
              <label key={l} className="flex min-h-6 items-center gap-1.5 text-sm"><input type="checkbox" className="h-4 w-4" checked={draft.logs.includes(l)} onChange={() => toggle('logs', l)} />{l}</label>
            ))}
          </fieldset>
          <fieldset className="flex flex-wrap items-center gap-3">
            <legend className="mb-1 text-xs font-medium">Level</legend>
            {EVENT_LEVELS.map((l) => (
              <label key={l.value} className="flex min-h-6 items-center gap-1.5 text-sm"><input type="checkbox" className="h-4 w-4" checked={draft.levels.includes(l.value)} onChange={() => toggle('levels', l.value)} />{l.label}</label>
            ))}
          </fieldset>
          <fieldset className="flex flex-wrap items-center gap-3">
            <legend className="mb-1 text-xs font-medium">Stored by</legend>
            {EVENT_SOURCES.map((s) => (
              <label key={s.value} className="flex min-h-6 items-center gap-1.5 text-sm"><input type="checkbox" className="h-4 w-4" checked={draft.sources.includes(s.value)} onChange={() => toggle('sources', s.value)} />{s.label}</label>
            ))}
          </fieldset>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" size="sm" className="h-9" data-testid="els-run"><Search className="mr-1.5 h-4 w-4" />Search</Button>
          <Button type="button" variant="outline" size="sm" className="h-9" onClick={reset}>Clear filters</Button>
          {params && <ExportButtons path="/event-logs/search/export" params={params} disabled={!data?.total} testId="els-export" />}
        </div>
      </form>

      {q.isLoading && <p className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" />Searching…</p>}
      {refusal && <p role="alert" className="text-sm text-status-critical" data-testid="els-refusal">{refusal}</p>}

      {data && (
        <div className="space-y-2">
          <p className="text-xs text-muted-foreground" data-testid="els-summary">
            {data.total} event{data.total === 1 ? '' : 's'} across {data.scope.devices} device{data.scope.devices === 1 ? '' : 's'} you can read event logs on, {formatDate(data.filters.from)} to {formatDate(data.filters.to)}.
          </p>
          {data.rows.length === 0
            ? <p className="text-sm text-muted-foreground" data-testid="els-empty">Nothing stored matches. An event that was not collected, matched by a monitor or fetched is not on the server.</p>
            : (
              <ScrollRegion label="Event log search results" className="overflow-x-auto rounded-md border bg-background">
                <table className="w-full text-sm" data-testid="els-table">
                  <thead>
                    <tr className="border-b bg-muted/50 text-left">
                      <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">Time</th>
                      <th scope="col" className="px-3 py-2 font-medium">Device</th>
                      <th scope="col" className="px-3 py-2 font-medium">Log</th>
                      <th scope="col" className="px-3 py-2 font-medium">Level</th>
                      <th scope="col" className="px-3 py-2 font-medium">Provider</th>
                      <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">Event ID</th>
                      <th scope="col" className="px-3 py-2 font-medium">Message</th>
                      <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">Stored by</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y">
                    {data.rows.map((r) => (
                      <tr key={`${r.source}:${r.key}`} data-testid="els-row" data-source={r.source} data-endpoint={r.device.id} data-event-id={r.eventId ?? ''}>
                        <td className="px-3 py-2 whitespace-nowrap align-top">{r.at ? formatDate(r.at) : 'unknown'}</td>
                        <td className="px-3 py-2 align-top">
                          {r.device.name ? <Link className="underline underline-offset-2" href={`/endpoints/${encodeURIComponent(r.device.id)}`}>{r.device.name}</Link> : <span className="text-muted-foreground">{r.device.id}</span>}
                          {r.customer && <div className="text-xs text-muted-foreground">{r.customer.name}{r.site ? ` · ${r.site.name}` : ''}</div>}
                        </td>
                        <td className="px-3 py-2 align-top">{r.log ?? 'unknown'}</td>
                        <td className="px-3 py-2 align-top"><StatusBadge tone={LEVEL_TONE[r.levelName] ?? 'unknown'} label={r.levelName} /></td>
                        <td className="px-3 py-2 align-top break-words">{r.provider ?? ''}</td>
                        <td className="px-3 py-2 align-top tabular-nums">{r.eventId ?? ''}</td>
                        <td className="px-3 py-2 align-top"><div className="max-w-xl whitespace-pre-wrap break-words">{r.message ?? ''}</div></td>
                        <td className="px-3 py-2 align-top text-xs">
                          {r.sourceLabel}
                          {r.source === 'collected' && r.redacted && <div className="text-muted-foreground">Redacted</div>}
                          {r.source === 'monitored' && <div className="text-muted-foreground">Seen {r.seen} time{r.seen === 1 ? '' : 's'}{r.firstSeenAt ? `, first ${formatDate(r.firstSeenAt)}` : ''}</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ScrollRegion>
            )}
          <Pager page={page} pageSize={data.pageSize} total={data.total} onPage={setPage} label="events" />
        </div>
      )}
    </div>
  );
}

'use client';

/**
 * Installation health, printable (0.319, sec.installation-health, §331).
 * GET /security/compliance/installation-health/report: the same redacted
 * body as the JSON export, audited by the server as an export before it
 * leaves. Plain headings, tables with header cells and words for every
 * status, so it reads the same printed, on a screen reader and in colour
 * or not. It certifies nothing; the statement on it says so.
 */
import * as React from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Printer } from 'lucide-react';
import { api } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { Button } from '@/components/ui/button';
import { PermissionChecking, Refused } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { scopeParam } from '@/lib/scope-param';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import { SEVERITY_WORD, STATUS_WORD, ihParams, when, type IhView } from '@/lib/installation-health';

const th = 'border px-2 py-1 text-left align-top font-semibold';
const td = 'border px-2 py-1 align-top';

export default function InstallationHealthReportPage() {
  const { can, isLoading, isBusinessOwner, technician } = usePermissions();
  const gate = permissionGate(isLoading, can(CAP.SECURITY_VIEW) && isBusinessOwner && !technician);
  const search = useLocationSearch();
  const customerId = useBrowserValue(() => scopeParam(search, 'customerId'), null) ?? '';
  const q = useQuery({
    queryKey: ['installation-health-report', customerId],
    queryFn: () => api.get('/security/compliance/installation-health/report', { params: ihParams(customerId) }).then((r) => r.data.data as IhView),
    enabled: gate === 'allowed', retry: false, staleTime: Infinity,
  });
  const v = q.data;
  return (
    <article className="mx-auto max-w-4xl space-y-5 text-sm print:max-w-none print:text-xs" aria-labelledby="ih-report-title">
      <div className="flex flex-wrap items-center gap-2 print:hidden">
        <Button size="sm" onClick={() => window.print()} disabled={!v}><Printer className="h-4 w-4 mr-1.5" />Print</Button>
        <Link className="text-sm underline" href={`/security/compliance/installation-health${customerId ? `?customerId=${encodeURIComponent(customerId)}` : ''}`}>Back to Installation health</Link>
      </div>
      <h1 id="ih-report-title" className="text-xl font-semibold">Installation health report</h1>
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : <Refused error={{ response: { status: 403, data: { message: 'This report is read by a Business Owner or a Platform Admin.' } } }} />
        : q.error ? <Refused error={q.error} /> : !v ? <p role="status">Preparing the report…</p> : (
          <>
            <dl className="grid grid-cols-[12rem_1fr] gap-1">
              <dt className="font-medium">Scope</dt><dd>{v.scope.kind === 'installation' ? 'This installation (host details included)' : `Customer: ${v.scope.customer?.name}`}</dd>
              <dt className="font-medium">Rem0te version</dt><dd>{v.appVersion}</dd>
              <dt className="font-medium">Report format</dt><dd>{v.schema} v{v.schemaVersion}{v.redacted ? ', redacted' : ''}</dd>
              <dt className="font-medium">Read at</dt><dd>{when(v.generatedAt)} ({v.generatedAt})</dd>
              <dt className="font-medium">Produced at</dt><dd>{when(v.exportedAt)} ({v.exportedAt})</dd>
            </dl>
            <p>{v.statement}</p>
            <section aria-labelledby="ih-r-summary">
              <h2 id="ih-r-summary" className="text-base font-semibold">Summary</h2>
              <p>Fail {v.summary.fail} · Unknown {v.summary.unknown} · Pass {v.summary.pass} · Not applicable {v.summary.not_applicable} · Information {v.summary.info} · Excepted {v.summary.excepted}</p>
            </section>
            <section aria-labelledby="ih-r-checks">
              <h2 id="ih-r-checks" className="text-base font-semibold">Checks</h2>
              <table className="w-full table-fixed border-collapse [overflow-wrap:anywhere]">
                <caption className="sr-only">Installation health checks</caption>
                <thead><tr><th scope="col" className={th}>Check</th><th scope="col" className={th}>Status</th><th scope="col" className={th}>Severity</th><th scope="col" className={th}>Observed (masked)</th><th scope="col" className={th}>Steps and verification</th></tr></thead>
                <tbody>
                  {v.checks.map((c) => (
                    <tr key={c.id} className="break-inside-avoid">
                      <th scope="row" className={th}>{c.title}<span className="block font-normal">{when(c.checkedAt)}</span></th>
                      <td className={td}>{STATUS_WORD[c.status]}{c.exception ? `; excepted until ${when(c.exception.expiresAt)} (owner ${c.exception.owner}): ${c.exception.reason}` : ''}</td>
                      <td className={td}>{SEVERITY_WORD[c.severity]}</td>
                      <td className={td}>{c.observed}</td>
                      <td className={td}>{c.steps} Verify: {c.verification} Roll back: {c.rollback}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
            {v.host ? (
              <section aria-labelledby="ih-r-host">
                <h2 id="ih-r-host" className="text-base font-semibold">Host details</h2>
                {v.host.error ? <p>The server checks could not be read: {v.host.error}</p> : (
                  <table className="w-full table-fixed border-collapse [overflow-wrap:anywhere]">
                    <caption className="sr-only">Server checks</caption>
                    <thead><tr><th scope="col" className={th}>Check</th><th scope="col" className={th}>Status</th><th scope="col" className={th}>Severity</th><th scope="col" className={th}>Observed (masked)</th></tr></thead>
                    <tbody>
                      {v.host.checks.map((h) => (
                        <tr key={h.id} className="break-inside-avoid">
                          <th scope="row" className={th}>{h.title}</th>
                          <td className={td}>{STATUS_WORD[h.status]}{h.acceptance ? `; accepted: ${h.acceptance.reason}${h.acceptance.expiresAt ? ` until ${when(h.acceptance.expiresAt)}` : ', no expiry'}` : ''}</td>
                          <td className={td}>{SEVERITY_WORD[h.severity]}</td>
                          <td className={td}>{h.observed}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </section>
            ) : null}
            <section aria-labelledby="ih-r-ex">
              <h2 id="ih-r-ex" className="text-base font-semibold">Exceptions</h2>
              {v.exceptions.length ? (
                <table className="w-full table-fixed border-collapse [overflow-wrap:anywhere]">
                  <caption className="sr-only">Exceptions, open and ended</caption>
                  <thead><tr><th scope="col" className={th}>Check</th><th scope="col" className={th}>Reason</th><th scope="col" className={th}>Owner</th><th scope="col" className={th}>Granted</th><th scope="col" className={th}>Expires</th><th scope="col" className={th}>Ended</th></tr></thead>
                  <tbody>
                    {v.exceptions.map((e) => (
                      <tr key={e.id}><th scope="row" className={th}>{e.checkId}</th><td className={td}>{e.reason}</td><td className={td}>{e.owner ?? '—'}</td><td className={td}>{when(e.grantedAt)}</td><td className={td}>{when(e.expiresAt)}</td><td className={td}>{e.endedAt ? `${when(e.endedAt)} (${e.endCause})` : 'Open'}</td></tr>
                    ))}
                  </tbody>
                </table>
              ) : <p>No exceptions.</p>}
            </section>
            <section aria-labelledby="ih-r-lim">
              <h2 id="ih-r-lim" className="text-base font-semibold">Limitations</h2>
              <ul className="list-disc pl-5">{v.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
            </section>
          </>
        )}
    </article>
  );
}

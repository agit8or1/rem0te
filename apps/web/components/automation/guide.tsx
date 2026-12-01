'use client';

/**
 * Software and automation, guided (0.95, UX P1-9; directive §15): search and
 * filter bars for the catalog, the script library and the schedules, the
 * facts of an entry or a version, and a device result's explanation. Display
 * only: it filters what the page already loaded and makes no request.
 */

import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import {
  SCRIPT_STEPS, scriptStep, softwareFailure,
  type CatalogFilter, type Fact, type ScheduleFilter, type ScriptFilter,
} from '@/lib/automation-guide';

const sel = 'h-9 rounded-md border border-input bg-background px-2 text-xs';

function Count({ shown, total, one, many }: { shown: number; total: number; one: string; many: string }) {
  return <span className="text-xs text-muted-foreground" aria-live="polite" data-testid="filter-count">{shown === total ? `${total} ${total === 1 ? one : many}` : `${shown} of ${total} ${many}`}</span>;
}

export function CatalogFilterBar({ value, onChange, shown, total }: { value: CatalogFilter; onChange: (v: CatalogFilter) => void; shown: number; total: number }) {
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="catalog-filter">
      <Input aria-label="Search the catalog" placeholder="Search by name, package id, publisher or version" className="h-9 max-w-sm text-xs" value={value.q} onChange={(e) => onChange({ ...value, q: e.target.value })} data-testid="catalog-search" />
      <select aria-label="Scope" className={sel} value={value.scope} onChange={(e) => onChange({ ...value, scope: e.target.value as CatalogFilter['scope'] })} data-testid="catalog-scope">
        <option value="">Master catalog and customer</option><option value="global">Master catalog only</option><option value="business">Customer only</option>
      </select>
      <select aria-label="Where the hash came from" className={sel} value={value.hash} onChange={(e) => onChange({ ...value, hash: e.target.value as CatalogFilter['hash'] })} data-testid="catalog-hash">
        <option value="">Any hash source</option><option value="winget_pkgs">Hash from winget-pkgs</option><option value="admin_pasted">Hash pasted</option>
      </select>
      <select aria-label="Detection rule" className={sel} value={value.detection} onChange={(e) => onChange({ ...value, detection: e.target.value as CatalogFilter['detection'] })} data-testid="catalog-detection">
        <option value="">Any detection rule</option><option value="display_name">Programs and Features name</option><option value="uninstall_key">Uninstall key</option><option value="file_version">File version</option>
      </select>
      <Count shown={shown} total={total} one="entry" many="entries" />
    </div>
  );
}

export function ScriptFilterBar({ value, onChange, shown, total }: { value: ScriptFilter; onChange: (v: ScriptFilter) => void; shown: number; total: number }) {
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="script-filter">
      <Input aria-label="Search scripts" placeholder="Search by name or customer" className="h-9 max-w-sm text-xs" value={value.q} onChange={(e) => onChange({ ...value, q: e.target.value })} data-testid="script-search" />
      <select aria-label="Review state" className={sel} value={value.state} onChange={(e) => onChange({ ...value, state: e.target.value as ScriptFilter['state'] })} data-testid="script-state">
        <option value="">Any review state</option><option value="approved">Has an approved version</option><option value="in_review">Has a version in review</option><option value="not_approved">Nothing approved yet</option>
      </select>
      <select aria-label="Risk" className={sel} value={value.risk} onChange={(e) => onChange({ ...value, risk: e.target.value as ScriptFilter['risk'] })} data-testid="script-risk">
        <option value="">Any risk</option><option value="low">Low risk</option><option value="medium">Medium risk</option><option value="high">High risk</option>
      </select>
      <select aria-label="Scope" className={sel} value={value.scope} onChange={(e) => onChange({ ...value, scope: e.target.value as ScriptFilter['scope'] })} data-testid="script-scope">
        <option value="">Master catalog and customer</option><option value="global">Master catalog only</option><option value="business">Customer only</option>
      </select>
      <Count shown={shown} total={total} one="script" many="scripts" />
    </div>
  );
}

export function ScheduleFilterBar({ value, onChange, shown, total }: { value: ScheduleFilter; onChange: (v: ScheduleFilter) => void; shown: number; total: number }) {
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2" data-testid="schedule-filter">
      <Input aria-label="Search schedules" placeholder="Search by name, task, devices or customer" className="h-9 max-w-sm text-xs" value={value.q} onChange={(e) => onChange({ ...value, q: e.target.value })} data-testid="schedule-search" />
      <select aria-label="State" className={sel} value={value.state} onChange={(e) => onChange({ ...value, state: e.target.value as ScheduleFilter['state'] })} data-testid="schedule-state">
        <option value="">Any state</option><option value="active">Active</option><option value="paused">Paused</option><option value="awaiting">Pending approval</option><option value="stopped">Rejected, revoked or expired</option>
      </select>
      <select aria-label="Task" className={sel} value={value.kind} onChange={(e) => onChange({ ...value, kind: e.target.value as ScheduleFilter['kind'] })} data-testid="schedule-kind">
        <option value="">Scripts and software</option><option value="script">Scripts</option><option value="software">Software</option>
      </select>
      <Count shown={shown} total={total} one="schedule" many="schedules" />
    </div>
  );
}

export function FactList({ facts, testid }: { facts: Fact[]; testid: string }) {
  return (
    <dl className="mt-2 grid grid-cols-1 gap-x-3 gap-y-1 sm:grid-cols-[12rem_1fr]" data-testid={testid}>
      {facts.map((f) => (
        <div key={f.label} className="contents">
          <dt className="text-muted-foreground">{f.label}</dt>
          <dd className={f.mono ? 'font-mono break-all' : 'break-words'}>{f.value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Written → reviewed → on the signer's allowlist → run, for one version. */
export function ScriptSteps({ status }: { status: string }) {
  const at = scriptStep(status);
  const reachedIdx = SCRIPT_STEPS.findIndex((s) => s.id === at.reached);
  return (
    <div className="space-y-2 text-xs" data-testid="script-steps" data-reached={at.reached}>
      <ol className="flex flex-wrap items-center gap-1.5">
        {SCRIPT_STEPS.map((s, i) => (
          <li key={s.id} className="flex items-center gap-1.5" data-testid={`script-step-${s.id}`} data-done={i <= reachedIdx ? '1' : '0'} title={s.means}>
            <Badge variant={i <= reachedIdx ? 'success' : 'outline'} className="text-xs">{s.label}</Badge>
            {i < SCRIPT_STEPS.length - 1 && <span aria-hidden="true" className="text-muted-foreground">→</span>}
          </li>
        ))}
      </ol>
      <p className="text-muted-foreground">{at.note}</p>
    </div>
  );
}

/** A device's software result in words: what happened and what to do, from its reason code. */
export function FailureNote({ reason, outcome }: { reason: string | null; outcome: string | null }) {
  const f = softwareFailure(reason) ?? softwareFailure(outcome);
  if (!f) return null;
  return (
    <span className="mt-1 block max-w-[22rem] text-muted-foreground" data-testid="software-failure" data-reason={reason ?? outcome ?? ''}>
      <span className="font-medium text-foreground">{f.title}.</span> {f.what} <span className="text-foreground">What to do:</span> {f.fix}
    </span>
  );
}

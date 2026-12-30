'use client';

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ago } from './device-model';

/**
 * Device control (0.243, sec.device-control, §239; docs/security-policies.md):
 * the removable-storage policy and application control the computer's
 * security_baseline read reported, on the device's Security tab.
 *
 * **Reported only.** Rem0te reads these settings and changes none of them;
 * there is no control here and none is implied. Display only: the words come
 * from the server's report (security-findings.service.ts deviceControlView).
 * Unknown is drawn as Unknown, never as allowed or blocked; "Not set" means
 * no policy read here denies it, which the card says in words. macOS and
 * Linux say plainly that nothing is collected.
 */

type DcState = 'denied' | 'not_denied' | 'not_set' | 'unknown';
type UsbState = 'disabled' | 'enabled' | 'not_registered' | 'unknown';
type AlState = 'enforced' | 'audit' | 'not_configured' | 'unknown';
type CiState = 'enforced' | 'audit' | 'off' | 'unknown';
export interface DeviceControlView {
  collected: boolean;
  reason: 'not_collected' | 'unsupported' | 'not_checked' | 'agent_too_old' | null;
  platform: string | null;
  checkedAt: string | null;
  stale: boolean;
  report: {
    reported: boolean;
    removableStorage: {
      denyAll: DcState;
      classes: { id: string; label: string; access: Partial<Record<'read' | 'write' | 'execute', DcState>> }[];
      mdmRemovableDiskWrite: DcState;
      usbStorageDriver: UsbState;
    };
    applicationControl: {
      appLocker: { read: boolean; collections: { type: string; state: AlState; rules: number | null }[]; error: string | null };
      appIdService: { read: boolean; running: boolean | null; status: string | null; startType: string | null; error: string | null };
      codeIntegrity: { read: boolean; kernel: CiState; usermode: CiState; error: string | null };
      /** 0.321 (sec.device-control-citool): CiTool's policy list; null from an agent before 0.321. */
      policies?: null | CiPoliciesView;
    };
    /** 0.313 (sec.device-control-sources): null from an agent before 0.313. */
    sources?: null | DcSourcesView;
  } | null;
}

export interface CiPoliciesView {
  read: boolean; total: number; error: string | null;
  policies: { id: string; base: boolean | null; signed: boolean | null; system: boolean | null; active: boolean | null; mode: 'audit' | 'enforced' | 'unknown'; userMode: boolean | null }[];
}

/** 0.321: the App Control policies CiTool lists in effect, besides Windows' own; unread is Unknown, never none. */
function CiPoliciesRow({ cp }: { cp: CiPoliciesView | null }) {
  if (cp === null) return <span className="text-muted-foreground">Not read by this agent; agents from 0.321 read it.</span>;
  if (!cp.read) return <span className="flex flex-wrap items-center gap-2"><StatusBadge tone="unknown" label="Unknown" /><span className="text-muted-foreground">Could not be read{cp.error ? `: ${cp.error}` : ''}</span></span>;
  const act = cp.policies.filter((p) => p.active === true && p.system !== true);
  if (act.length === 0) return <StatusBadge tone="neutral" label="None in effect besides Windows’ own" />;
  return (
    <ul className="flex flex-col gap-1">
      {act.map((p) => (
        <li key={p.id} data-policy={p.id} data-mode={p.mode} className="flex flex-wrap items-center gap-2">
          <StatusBadge tone={p.mode === 'enforced' ? 'success' : p.mode === 'audit' ? 'info' : 'unknown'}
            label={`${p.mode === 'enforced' ? 'Enforced' : p.mode === 'audit' ? 'Audit mode' : 'Mode unknown'}${p.userMode ? ', user mode' : ''}`} />
          <span className="text-xs text-muted-foreground">
            {p.base === false ? 'Supplemental' : p.base ? 'Base' : 'Base or supplemental unknown'}, {p.signed ? 'signed' : p.signed === false ? 'unsigned' : 'signing unknown'}, <span className="font-mono">{p.id}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

type GuidList = { state: 'set' | 'nokey' | 'unreadable'; guids: string[] };
export interface DcSourcesView {
  wpdSecond: { read: DcState; write: DcState };
  custom: { read: DcState; write: DcState; readList: GuidList; writeList: GuidList };
  defender: { enabled: 'on' | 'off' | 'not_set' | 'unknown'; defaultEnforcement: 'allow' | 'deny' | 'not_set' | 'unknown' };
  perUser: { read: boolean; accounts: number; unreadable: number; denyAll: number; diskWrite: number; denied: number; error: string | null };
}

const DEF: Record<DcSourcesView['defender']['enabled'], { tone: Tone; label: string }> = {
  on: { tone: 'info', label: 'On' }, off: { tone: 'neutral', label: 'Off' }, not_set: { tone: 'neutral', label: 'Not set' }, unknown: { tone: 'unknown', label: 'Unknown' },
};
const DEF_ENF: Record<DcSourcesView['defender']['defaultEnforcement'], string> = { allow: 'default allow', deny: 'default deny', not_set: 'default not set', unknown: 'default unknown' };
const listText = (l: GuidList) => (l.state === 'unreadable' ? 'list could not be read' : l.state === 'nokey' ? 'no list' : `${l.guids.length} class${l.guids.length === 1 ? '' : 'es'} listed`);

/** 0.313: the sources 0.243 did not read, each in words; unknown stays unknown. */
function SourcesSection({ src }: { src: DcSourcesView }) {
  const pu = src.perUser;
  return (
    <section aria-labelledby="dc-sources" data-testid="device-control-sources">
      <h3 id="dc-sources" className="mb-1 text-sm font-semibold">Other device-control sources</h3>
      <dl className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-1">
        <dt className="text-muted-foreground">WPD, second class key: read / write</dt>
        <dd className="flex flex-wrap gap-2"><StatusBadge {...DC[src.wpdSecond.read]} data-state={src.wpdSecond.read} /><StatusBadge {...DC[src.wpdSecond.write]} data-testid="dc-wpdSecond-write" data-state={src.wpdSecond.write} /></dd>
        <dt className="text-muted-foreground">Custom Classes: deny read</dt>
        <dd className="flex flex-wrap items-center gap-2"><StatusBadge {...DC[src.custom.read]} data-state={src.custom.read} /><span className="text-xs text-muted-foreground">{listText(src.custom.readList)}</span></dd>
        <dt className="text-muted-foreground">Custom Classes: deny write</dt>
        <dd className="flex flex-wrap items-center gap-2"><StatusBadge {...DC[src.custom.write]} data-testid="dc-custom-write" data-state={src.custom.write} /><span className="text-xs text-muted-foreground">{listText(src.custom.writeList)}</span></dd>
        <dt className="text-muted-foreground">Defender for Endpoint device control</dt>
        <dd className="flex flex-wrap items-center gap-2"><StatusBadge {...DEF[src.defender.enabled]} data-testid="dc-defender" data-state={src.defender.enabled} />{src.defender.enabled === 'on' && <span className="text-xs text-muted-foreground">{DEF_ENF[src.defender.defaultEnforcement]}; its rules are not read</span>}</dd>
        <dt className="text-muted-foreground">Per-user policy</dt>
        <dd data-testid="dc-per-user" data-read={pu.read ? 'yes' : 'no'}>
          {!pu.read
            ? <span className="flex flex-wrap items-center gap-2"><StatusBadge tone="unknown" label="Unknown" /><span className="text-xs text-muted-foreground">Could not be read{pu.error ? `: ${pu.error}` : ''}</span></span>
            : <span className="text-xs">{pu.accounts === 0 ? 'No signed-in accounts to read.' : `Denies removable storage for ${pu.denied} of ${pu.accounts} signed-in account${pu.accounts === 1 ? '' : 's'}${pu.unreadable ? `; ${pu.unreadable} could not be read` : ''}. A per-user policy covers only that account.`}</span>}
        </dd>
      </dl>
    </section>
  );
}

const DC: Record<DcState, { tone: Tone; label: string }> = {
  denied: { tone: 'success', label: 'Denied' }, not_denied: { tone: 'neutral', label: 'Not denied' },
  not_set: { tone: 'neutral', label: 'Not set' }, unknown: { tone: 'unknown', label: 'Unknown' },
};
const USB: Record<UsbState, { tone: Tone; label: string }> = {
  disabled: { tone: 'success', label: 'Disabled' }, enabled: { tone: 'neutral', label: 'Enabled' },
  not_registered: { tone: 'neutral', label: 'Not registered' }, unknown: { tone: 'unknown', label: 'Unknown' },
};
const AL: Record<AlState, { tone: Tone; label: string }> = {
  enforced: { tone: 'success', label: 'Enforced' }, audit: { tone: 'info', label: 'Audit only' },
  not_configured: { tone: 'neutral', label: 'Not configured' }, unknown: { tone: 'unknown', label: 'Unknown' },
};
const CI: Record<CiState, { tone: Tone; label: string }> = {
  enforced: { tone: 'success', label: 'Enforced' }, audit: { tone: 'info', label: 'Audit only' },
  off: { tone: 'neutral', label: 'Off' }, unknown: { tone: 'unknown', label: 'Unknown' },
};
const ACCESS = ['read', 'write', 'execute'] as const;
const ACCESS_LABEL = { read: 'Read', write: 'Write', execute: 'Execute' } as const;

const REASON: Record<Exclude<DeviceControlView['reason'], null>, string> = {
  not_collected: 'Not collected on this platform. Device control is read on Windows only; nothing is reported for macOS or Linux, and nothing is assumed.',
  unsupported: 'Not collected on this platform.',
  not_checked: 'Not checked yet. Run all security checks from the Diagnostics tab.',
  agent_too_old: 'Not reported: this device’s agent is older than 0.243, which added the device-control read. Every value is unknown until it updates.',
};

export function DeviceControlReportCard({ view }: { view: DeviceControlView | undefined }) {
  if (!view) return null;
  const r = view.report;
  return (
    <Card data-testid="device-control-report" data-collected={view.collected ? 'yes' : 'no'} data-reason={view.reason ?? ''}>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Device control</CardTitle>
        <p className="text-xs text-muted-foreground">
          Removable storage and application control, as the device reports them. Reported only: Rem0te reads these settings and changes none of them.
        </p>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {view.reason && <p className="text-muted-foreground" data-testid="device-control-reason">{REASON[view.reason]}</p>}
        {r && r.reported && (
          <>
            <p className="text-xs text-muted-foreground">
              Read {view.checkedAt ? ago(view.checkedAt) : 'at an unknown time'}{view.stale ? '; this reading is older than four days and may no longer be true' : ''}.
            </p>
            <section aria-labelledby="dc-removable" data-testid="device-control-removable">
              <h3 id="dc-removable" className="mb-1 text-sm font-semibold">Removable storage policy</h3>
              <dl className="mb-2 grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-1">
                <dt className="text-muted-foreground">All classes (Deny_All)</dt>
                <dd><StatusBadge {...DC[r.removableStorage.denyAll]} data-testid="dc-deny-all" data-state={r.removableStorage.denyAll} /></dd>
                <dt className="text-muted-foreground">MDM: deny writing to removable disks</dt>
                <dd><StatusBadge {...DC[r.removableStorage.mdmRemovableDiskWrite]} data-state={r.removableStorage.mdmRemovableDiskWrite} /></dd>
                <dt className="text-muted-foreground">USB mass-storage driver</dt>
                <dd><StatusBadge {...USB[r.removableStorage.usbStorageDriver]} data-testid="dc-usbstor" data-state={r.removableStorage.usbStorageDriver} /></dd>
              </dl>
              <table className="w-full text-left text-xs">
                <caption className="sr-only">Removable storage classes and the access a policy denies</caption>
                <thead>
                  <tr className="border-b">
                    <th scope="col" className="py-1 pr-2 font-medium">Class</th>
                    {ACCESS.map((a) => <th key={a} scope="col" className="py-1 pr-2 font-medium">{ACCESS_LABEL[a]}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {r.removableStorage.classes.map((c) => (
                    <tr key={c.id} className="border-b last:border-0" data-class={c.id}>
                      <th scope="row" className="py-1 pr-2 font-normal">{c.label}</th>
                      {ACCESS.map((a) => (
                        <td key={a} className="py-1 pr-2" data-access={a} data-state={c.access[a] ?? 'n/a'}>
                          {c.access[a] ? <StatusBadge {...DC[c.access[a]!]} /> : <span className="text-muted-foreground">No such policy</span>}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="mt-1 text-xs text-muted-foreground">
                {r.sources
                  ? 'Not set means no machine policy read here denies it. Third-party tools are not read, so a device they restrict can still show Not set.'
                  : 'Not set means no machine policy read here denies it. Per-user policy, Defender for Endpoint device control and third-party tools are not read, so a device they restrict can still show Not set. Agents from 0.313 read more of these.'}
              </p>
            </section>
            {r.sources && <SourcesSection src={r.sources} />}
            <section aria-labelledby="dc-appcontrol" data-testid="device-control-apps">
              <h3 id="dc-appcontrol" className="mb-1 text-sm font-semibold">Application control</h3>
              <dl className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-1">
                <dt className="text-muted-foreground">AppLocker</dt>
                <dd data-testid="dc-applocker" data-read={r.applicationControl.appLocker.read ? 'yes' : 'no'}>
                  {!r.applicationControl.appLocker.read
                    ? <span className="flex flex-wrap items-center gap-2"><StatusBadge tone="unknown" label="Unknown" /><span className="text-muted-foreground">Could not be read{r.applicationControl.appLocker.error ? `: ${r.applicationControl.appLocker.error}` : ''}</span></span>
                    : r.applicationControl.appLocker.collections.length === 0
                      ? <StatusBadge tone="neutral" label="No rule collections" />
                      : (
                        <ul className="flex flex-wrap gap-2">
                          {r.applicationControl.appLocker.collections.map((c) => (
                            <li key={c.type} data-collection={c.type} data-state={c.state}>
                              <StatusBadge {...AL[c.state]} label={`${c.type}: ${AL[c.state].label}${c.rules === null ? '' : `, ${c.rules} rule${c.rules === 1 ? '' : 's'}`}`} />
                            </li>
                          ))}
                        </ul>
                      )}
                </dd>
                <dt className="text-muted-foreground">Application Identity service</dt>
                <dd data-testid="dc-appidsvc">
                  {r.applicationControl.appIdService.read
                    ? <StatusBadge tone={r.applicationControl.appIdService.running ? 'success' : 'neutral'} label={`${r.applicationControl.appIdService.status ?? 'Unknown'}${r.applicationControl.appIdService.startType ? ` (${r.applicationControl.appIdService.startType})` : ''}`} />
                    : <StatusBadge tone="unknown" label="Unknown" />}
                </dd>
                <dt className="text-muted-foreground">App Control (WDAC), user mode</dt>
                <dd><StatusBadge {...CI[r.applicationControl.codeIntegrity.usermode]} data-testid="dc-ci-user" data-state={r.applicationControl.codeIntegrity.usermode} /></dd>
                <dt className="text-muted-foreground">App Control (WDAC), kernel mode</dt>
                <dd><StatusBadge {...CI[r.applicationControl.codeIntegrity.kernel]} data-state={r.applicationControl.codeIntegrity.kernel} /></dd>
                {r.applicationControl.policies !== undefined && (
                  <>
                    <dt className="text-muted-foreground">App Control policies (CiTool)</dt>
                    <dd data-testid="dc-ci-policies" data-read={r.applicationControl.policies?.read ? 'yes' : 'no'}><CiPoliciesRow cp={r.applicationControl.policies} /></dd>
                  </>
                )}
              </dl>
              <p className="mt-1 text-xs text-muted-foreground">
                AppLocker enforces nothing unless the Application Identity service runs. Kernel-mode enforcement can come from Microsoft’s own policies (such as the vulnerable driver block list), so on its own it is not an allow list.
              </p>
            </section>
          </>
        )}
      </CardContent>
    </Card>
  );
}

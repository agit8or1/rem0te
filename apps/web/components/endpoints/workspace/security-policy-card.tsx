'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { securityPoliciesApi } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import {
  AUTHORITY_CONFLICT_TEXT, AUTHORITY_SETTING_TEXT, AUTHORITY_TEXT, AUTHORITY_TONE, CONTROL_STATE_TEXT, CONTROL_STATE_TONE, DEVICE_STATE_TEXT, DEVICE_STATE_TONE,
  OUTCOME_TEXT, SIGNAL_TEXT, VALUE_TEXT, changeText, type EffectiveView,
} from '@/lib/security-policies';
import { shortDate } from '@/lib/security-exceptions';

/**
 * The effective security policy on one device (0.127, sec.policy-engine,
 * §120): which policies reach it, what each control should be, which
 * assignment decided it and why, and whether the device has it. Drawn only
 * for someone with security:view (the route checks it again).
 *
 * Display only and audit mode: nothing here changes the device. A conflict is
 * shown as a conflict with the assignments that disagree, never as one value.
 *
 * 0.128 (§121): who manages each setting on the device ("Managed by Group
 * Policy"), a conflict with another authority (flagged, never fought), and
 * the last change of each policy's state here (history only).
 *
 * 0.142 (§134): assignments scheduled to reach this device, when an
 * assignment in force ends, and the device's management signals (an MDM or
 * the Configuration Manager client, from its Windows Update scan), which make
 * a setting with no listed location read as "Authority not known".
 */
export function DeviceSecurityPolicyCard({ endpointId }: { endpointId: string }) {
  const { can } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW);
  const q = useQuery<EffectiveView>({
    queryKey: ['endpoint-security-policy', endpointId],
    queryFn: () => securityPoliciesApi.effective(endpointId).then((r) => r.data?.data),
    enabled: allowed,
    retry: false,
  });
  if (!allowed) return null;
  const v = q.data;
  return (
    <Card data-testid="security-policy-effective">
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Security policy</CardTitle>
        <p className="text-xs text-muted-foreground">
          What this device should have, from the policies assigned to it, and whether its findings show it. Audit mode: nothing is changed on the device.
          {' '}<Link href="/security/compliance/policies" className="underline">Security policies</Link>
        </p>
      </CardHeader>
      <CardContent className="space-y-3">
        {q.isError && <p className="text-sm text-destructive">Could not load the security policy for this device.</p>}
        {!v && !q.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
        {v && v.managementSignals?.note && (
          <p className="text-xs text-muted-foreground" data-testid="security-policy-signals" data-signals={v.managementSignals.signals.join(',')}>
            {v.managementSignals.signals.map((x) => SIGNAL_TEXT[x]).join(' and ')}: {v.managementSignals.note}
          </p>
        )}
        {v && (v.upcoming?.length ?? 0) > 0 && (
          <ul className="space-y-0.5 text-xs text-muted-foreground" data-testid="security-policy-upcoming">
            {v.upcoming!.map((u) => <li key={u.assignmentId}>Scheduled: {u.policyName} ({u.scope}{u.exclude ? ', exclusion' : ''}) from {shortDate(u.startsAt)}{u.endsAt ? ` until ${shortDate(u.endsAt)}` : ''}. Not in force yet.</li>)}
          </ul>
        )}
        {v && (v.policies.length === 0 ? (
          <p className="text-sm text-muted-foreground">No security policy is in force on this device.</p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span>Overall:</span>
              <StatusBadge tone={DEVICE_STATE_TONE[v.state]} label={DEVICE_STATE_TEXT[v.state]} data-testid="security-policy-effective-state" />
              <span className="text-xs text-muted-foreground">
                From {v.policies.map((p) => `${p.name} (revision ${p.revision})`).join(', ')}.
                {v.otherPlatform > 0 && ` ${v.otherPlatform} setting${v.otherPlatform === 1 ? '' : 's'} for other platforms not counted.`}
              </span>
            </div>
            {v.policies.some((p) => p.lastChange) && (
              <ul className="space-y-0.5 text-xs text-muted-foreground" data-testid="security-policy-drift">
                {v.policies.filter((p) => p.lastChange).map((p) => <li key={p.id}>{p.name}: {changeText(p.lastChange!)}.</li>)}
              </ul>
            )}
            {((v.ignored ?? 0) > 0 || (v.authorityConflicts ?? 0) > 0) && (
              <p className="text-xs text-muted-foreground" data-testid="security-policy-authority-counts">
                {(v.ignored ?? 0) > 0 && `${v.ignored} setting${v.ignored === 1 ? '' : 's'} left to another authority (not counted as compliant). `}
                {(v.authorityConflicts ?? 0) > 0 && `${v.authorityConflicts} conflict${v.authorityConflicts === 1 ? '' : 's'} with another authority.`}
              </p>
            )}
            {v.excluded.length > 0 && (
              <p className="text-xs text-muted-foreground">Excluded here: {v.excluded.map((x) => `${x.policyName} (${x.scope})`).join(', ')}.</p>
            )}
            <ul className="divide-y rounded-md border">
              {v.settings.map((x) => (
                <li key={x.controlId} className="space-y-1 px-3 py-2" data-control={x.controlId} data-compliance={x.compliance}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-medium">{x.title}</span>
                    <span className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="text-muted-foreground">{x.value ? VALUE_TEXT[x.value] : 'No value: conflict'}</span>
                      {x.authority && <StatusBadge tone={AUTHORITY_TONE[x.authority]} label={AUTHORITY_TEXT[x.authority]} data-authority={x.authority} />}
                      <StatusBadge tone={CONTROL_STATE_TONE[x.compliance]} label={CONTROL_STATE_TEXT[x.compliance]} />
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground">{x.reason}</p>
                  {x.authoritySetting && x.authoritySetting !== 'external_audit' && <p className="text-xs text-muted-foreground">Policy: {AUTHORITY_SETTING_TEXT[x.authoritySetting]}.</p>}
                  {x.authorityConflict && <p className="text-xs text-status-warning" data-testid="security-policy-authority-conflict">{AUTHORITY_CONFLICT_TEXT[x.authorityConflict]}</p>}
                  {x.candidates.length > 1 && (
                    <details className="text-xs text-muted-foreground">
                      <summary className="cursor-pointer">Every assignment that reaches this control ({x.candidates.length})</summary>
                      <ul className="mt-1 space-y-0.5">
                        {x.candidates.map((c) => <li key={c.assignmentId}>{c.policyName}, {c.scope}: {VALUE_TEXT[c.value]}. {OUTCOME_TEXT[c.outcome]}.{c.endsAt ? ` Ends ${shortDate(c.endsAt)}.` : ''}</li>)}
                      </ul>
                    </details>
                  )}
                </li>
              ))}
            </ul>
          </>
        ))}
      </CardContent>
    </Card>
  );
}

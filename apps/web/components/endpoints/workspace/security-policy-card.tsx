'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { securityPoliciesApi } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import {
  CONTROL_STATE_TEXT, CONTROL_STATE_TONE, DEVICE_STATE_TEXT, DEVICE_STATE_TONE, OUTCOME_TEXT, VALUE_TEXT, type EffectiveView,
} from '@/lib/security-policies';

/**
 * The effective security policy on one device (0.127, sec.policy-engine,
 * §120): which policies reach it, what each control should be, which
 * assignment decided it and why, and whether the device has it. Drawn only
 * for someone with security:view (the route checks it again).
 *
 * Display only and audit mode: nothing here changes the device. A conflict is
 * shown as a conflict with the assignments that disagree, never as one value.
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
        {v && (v.policies.length === 0 ? (
          <p className="text-sm text-muted-foreground">No security policy is assigned to this device.</p>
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
                      <StatusBadge tone={CONTROL_STATE_TONE[x.compliance]} label={CONTROL_STATE_TEXT[x.compliance]} />
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground">{x.reason}</p>
                  {x.candidates.length > 1 && (
                    <details className="text-xs text-muted-foreground">
                      <summary className="cursor-pointer">Every assignment that reaches this control ({x.candidates.length})</summary>
                      <ul className="mt-1 space-y-0.5">
                        {x.candidates.map((c) => <li key={c.assignmentId}>{c.policyName}, {c.scope}: {VALUE_TEXT[c.value]}. {OUTCOME_TEXT[c.outcome]}.</li>)}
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

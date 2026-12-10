'use client';

/**
 * A customer's security score weights (0.141, sec.score-weights, §133;
 * docs/security-scores.md), on the Center's customer level.
 *
 * Reading shows the weights each category counts for and the critical cap,
 * whether they are Rem0te's defaults, and how many devices' latest snapshot
 * was scored with other weights (history is never recomputed). Changing them
 * is offered only when the server says this person may (`canConfigure`:
 * security:configure over every device of the customer); the server checks
 * again, may ask to confirm it is you (security.weights), and audits the
 * change. Putting the defaults back is asked with useConfirm().
 */
import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { securityScoreWeightsApi } from '@/lib/api-client';
import { useAsks, confirmSentence } from '@/lib/confirm-policy';
import { useConfirm } from '@/components/providers/confirm-provider';
import { CATEGORY_LABEL, weightsCheck, type WeightsAtLevel, type WeightsView } from '@/lib/security-compliance';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { apiMessage } from '@/components/reports/report-kit';

export function ScoreWeightsCard({ customerId, atLevel }: { customerId: string; atLevel?: WeightsAtLevel }) {
  const qc = useQueryClient();
  const ask = useConfirm();
  const asks = useAsks('security.weights');
  const q = useQuery({
    queryKey: ['security-score-weights', customerId],
    queryFn: () => securityScoreWeightsApi.get(customerId).then((r) => r.data?.data as WeightsView),
    retry: (n, e) => ![403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2,
  });
  const [editing, setEditing] = React.useState(false);
  const [form, setForm] = React.useState<Record<string, number | ''>>({});
  const [cap, setCap] = React.useState<number | ''>('');
  const v = q.data;
  const begin = () => {
    if (!v) return;
    setForm({ ...v.current.categories });
    setCap(v.current.criticalCap);
    setEditing(true);
  };
  const done = () => {
    setEditing(false);
    qc.invalidateQueries({ queryKey: ['security-score-weights', customerId] });
    qc.invalidateQueries({ queryKey: ['security-compliance'] });
  };
  const save = useMutation({
    mutationFn: () => securityScoreWeightsApi.set({
      customerId, expectedRevision: v?.current.revision ?? 0,
      categories: Object.fromEntries(Object.entries(form).map(([k, x]) => [k, Number(x)])), criticalCap: Number(cap),
    }),
    onSuccess: () => { save.reset(); done(); },
  });
  const reset = useMutation({
    mutationFn: () => securityScoreWeightsApi.set({ customerId, expectedRevision: v?.current.revision ?? 0, default: true }),
    onSuccess: () => { reset.reset(); done(); },
  });

  if (q.isError || !v) {
    // Without security:view the Center itself is refused; any other failure says so here, in this section only.
    return q.isError ? <p className="text-sm text-destructive">Could not load this customer’s score weights.</p> : null;
  }
  const check = weightsCheck(form, v.rules);
  const capOk = cap !== '' && Number.isInteger(cap) && cap >= v.rules.capMin && cap <= v.rules.capMax;
  const valid = check.inBounds && check.sum === v.rules.sum && capOk;
  const num = (s: string): number | '' => (s.trim() === '' ? '' : Number(s));

  return (
    <Card data-testid="score-weights-card">
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Score weights</CardTitle>
        <p className="text-xs text-muted-foreground">
          How much each category counts in this customer’s Security Posture score, and the most a device with a failed critical
          control can score. Unknown and stale controls still count neither way. A change applies from the next snapshot; every
          day already stored keeps the score its own weights gave.
        </p>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone={v.current.source === 'default' || v.current.isDefault ? 'neutral' : 'info'}
            label={v.current.source === 'default' ? 'Rem0te’s defaults' : v.current.isDefault ? `Revision ${v.current.revision}: the defaults` : `Revision ${v.current.revision}: this customer’s own`}
            data-testid="score-weights-source" />
          <span className="text-muted-foreground">A failed critical control caps the score at <span className="tabular-nums" data-testid="score-weights-cap">{v.current.criticalCap}</span>.</span>
        </div>
        {atLevel && atLevel.otherWeights > 0 && (
          <p className="text-muted-foreground" data-testid="score-weights-other">
            {atLevel.otherWeights} device{atLevel.otherWeights === 1 ? '’s' : 's’'} latest snapshot was scored with other weights (before the last change). It is not recomputed; the next snapshot uses these.
          </p>
        )}
        {!editing ? (
          <>
            <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-2" data-testid="score-weights-list">
              {v.rules.categories.map((k) => (
                <div key={k} className="flex justify-between gap-2 border-b py-1">
                  <dt>{CATEGORY_LABEL[k] ?? k}</dt>
                  <dd className="tabular-nums">{v.current.categories[k]}{v.current.categories[k] !== v.defaults.categories[k] && <span className="text-muted-foreground"> (default {v.defaults.categories[k]})</span>}</dd>
                </div>
              ))}
            </dl>
            {v.canConfigure && (
              <div className="flex flex-wrap gap-2">
                <Button type="button" size="sm" variant="outline" onClick={begin} data-testid="score-weights-edit">Change weights</Button>
                {!v.current.isDefault && (
                  <Button type="button" size="sm" variant="outline" disabled={reset.isPending} data-testid="score-weights-reset"
                    onClick={async () => {
                      const ok = await ask({
                        title: 'Put the default weights back?',
                        description: `Every device of ${v.customer.name} is scored with Rem0te’s defaults from its next snapshot. Days already stored keep their scores. Recorded in the audit log. ${confirmSentence(asks)}`,
                        confirmLabel: 'Use the defaults',
                      });
                      if (ok) reset.mutate();
                    }}>Use the defaults</Button>
                )}
              </div>
            )}
            {reset.isError && <p className="text-destructive" role="alert">{apiMessage(reset.error, 'The weights were not changed.')}</p>}
          </>
        ) : (
          <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (valid && !save.isPending) save.mutate(); }} data-testid="score-weights-form">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              {v.rules.categories.map((k) => (
                <div key={k} className="space-y-1">
                  <Label htmlFor={`weight-${k}`} className="text-xs">{CATEGORY_LABEL[k] ?? k}</Label>
                  <Input id={`weight-${k}`} type="number" inputMode="numeric" min={v.rules.min} max={v.rules.max} step={1}
                    value={form[k] ?? ''} onChange={(e) => setForm((f) => ({ ...f, [k]: num(e.target.value) }))} data-testid={`score-weight-${k}`} />
                </div>
              ))}
              <div className="space-y-1">
                <Label htmlFor="weight-cap" className="text-xs">Critical cap ({v.rules.capMin}–{v.rules.capMax})</Label>
                <Input id="weight-cap" type="number" inputMode="numeric" min={v.rules.capMin} max={v.rules.capMax} step={1}
                  value={cap} onChange={(e) => setCap(num(e.target.value))} data-testid="score-weight-cap" />
              </div>
            </div>
            <p className={check.sum === v.rules.sum ? 'text-muted-foreground' : 'text-destructive'} data-testid="score-weights-sum" aria-live="polite">
              Total {check.sum} of {v.rules.sum}. Each weight is a whole number from {v.rules.min} to {v.rules.max}; the cap can only be lowered.
            </p>
            <p className="text-xs text-muted-foreground">Recorded in the audit log. {confirmSentence(asks)}</p>
            {save.isError && <p className="text-destructive" role="alert" data-testid="score-weights-error">{apiMessage(save.error, 'The weights were refused.')}</p>}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" size="sm" disabled={!valid || save.isPending} data-testid="score-weights-save">{save.isPending ? 'Saving…' : 'Save weights'}</Button>
              <Button type="button" size="sm" variant="outline" onClick={() => { save.reset(); setEditing(false); }}>Cancel</Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}

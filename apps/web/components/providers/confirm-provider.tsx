'use client';

/**
 * One confirmation dialog for the whole console (0.100, UX P0-3, F-11), in
 * place of `window.confirm`: the browser's own prompt cannot be themed, read
 * its title to a screen reader reliably, or say which button is destructive.
 *
 *   const confirmAsk = useConfirm();
 *   if (await confirmAsk({ title: 'Revoke “Build”?', description: '…', confirmLabel: 'Revoke', destructive: true })) revoke.mutate(id);
 *
 * 0.249 (ux.patching-reason-prompts): the same dialog asks for a reason, in
 * place of `window.prompt`. With `reason`, the answer is the reason trimmed,
 * or null when the person did not confirm; the confirm button stays disabled
 * until the reason fits the field's bounds (lib/reason-field.ts), which are
 * the API's own.
 *
 *   const why = await confirmAsk({ title: 'Revoke this policy?', description: '…', confirmLabel: 'Revoke', destructive: true,
 *     reason: { label: 'Why revoke it?', ...PATCHING_REASON_BOUNDS } });
 *   if (why !== null) revoke.mutate(why);
 *
 * Escape, Cancel and clicking outside all answer false (or null). Only one
 * question is open at a time; asking again while one is open answers the
 * first false (or null).
 */

import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from 'react';
import { ConfirmDialog } from '@/components/common/confirm-dialog';
import { reasonState, type ReasonField } from '@/lib/reason-field';

export interface ConfirmOptions {
  title: string;
  description: string;
  confirmLabel?: string;
  destructive?: boolean;
  /** 0.249: ask for a reason too; the answer is then the reason (or null). */
  reason?: ReasonField;
}

type Ask = {
  (o: ConfirmOptions & { reason: ReasonField }): Promise<string | null>;
  (o: ConfirmOptions & { reason?: undefined }): Promise<boolean>;
};
type Answer = boolean | string | null;
const ConfirmContext = createContext<Ask | null>(null);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [opts, setOpts] = useState<ConfirmOptions | null>(null);
  const [reasonText, setReasonText] = useState('');
  const resolver = useRef<{ resolve: (a: Answer) => void; withReason: boolean } | null>(null);

  const settle = useCallback((ok: boolean) => {
    const r = resolver.current;
    resolver.current = null;
    if (r) {
      if (!r.withReason) r.resolve(ok);
      else {
        // Checked again here, not only by the disabled button: a reason that does not fit is never answered.
        const s = opts?.reason ? reasonState(reasonText, opts.reason) : null;
        r.resolve(ok && s?.ok ? s.value : null);
      }
    }
    setOpts(null);
  }, [opts, reasonText]);

  const ask = useCallback((o: ConfirmOptions) => {
    const prev = resolver.current;
    if (prev) prev.resolve(prev.withReason ? null : false);
    // On the next tick: asked from a menu item, the menu must finish closing
    // first, or Radix leaves the page with pointer-events: none.
    setTimeout(() => { setReasonText(''); setOpts(o); }, 0);
    return new Promise<Answer>((resolve) => { resolver.current = { resolve, withReason: !!o.reason }; });
  }, []) as Ask;

  return (
    <ConfirmContext.Provider value={ask}>
      {children}
      <ConfirmDialog
        open={opts !== null}
        onOpenChange={(open) => { if (!open) settle(false); }}
        title={opts?.title ?? ''}
        description={opts?.description ?? ''}
        confirmLabel={opts?.confirmLabel}
        destructive={opts?.destructive}
        reason={opts?.reason ? { field: opts.reason, value: reasonText, onChange: setReasonText } : undefined}
        onConfirm={() => settle(true)}
      />
    </ConfirmContext.Provider>
  );
}

/**
 * Ask the person to confirm; resolves true only when they press the confirm
 * button. With `reason`, resolves the reason they gave (trimmed), or null.
 */
export function useConfirm(): Ask {
  const ask = useContext(ConfirmContext);
  if (!ask) throw new Error('useConfirm needs <ConfirmProvider> (app/layout.tsx)');
  return ask;
}

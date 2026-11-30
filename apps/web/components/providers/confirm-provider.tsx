'use client';

/**
 * One confirmation dialog for the whole console (0.100, UX P0-3, F-11), in
 * place of `window.confirm`: the browser's own prompt cannot be themed, read
 * its title to a screen reader reliably, or say which button is destructive.
 *
 *   const confirmAsk = useConfirm();
 *   if (await confirmAsk({ title: 'Revoke “Build”?', description: '…', confirmLabel: 'Revoke', destructive: true })) revoke.mutate(id);
 *
 * Escape, Cancel and clicking outside all answer false. Only one question is
 * open at a time; asking again while one is open answers the first false.
 */

import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from 'react';
import { ConfirmDialog } from '@/components/common/confirm-dialog';

export interface ConfirmOptions {
  title: string;
  description: string;
  confirmLabel?: string;
  destructive?: boolean;
}

type Ask = (o: ConfirmOptions) => Promise<boolean>;
const ConfirmContext = createContext<Ask | null>(null);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [opts, setOpts] = useState<ConfirmOptions | null>(null);
  const resolver = useRef<((ok: boolean) => void) | null>(null);

  const settle = useCallback((ok: boolean) => {
    resolver.current?.(ok);
    resolver.current = null;
    setOpts(null);
  }, []);

  const ask = useCallback<Ask>((o) => {
    resolver.current?.(false);
    // On the next tick: asked from a menu item, the menu must finish closing
    // first, or Radix leaves the page with pointer-events: none.
    setTimeout(() => setOpts(o), 0);
    return new Promise<boolean>((resolve) => { resolver.current = resolve; });
  }, []);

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
        onConfirm={() => settle(true)}
      />
    </ConfirmContext.Provider>
  );
}

/** Ask the person to confirm; resolves true only when they press the confirm button. */
export function useConfirm(): Ask {
  const ask = useContext(ConfirmContext);
  if (!ask) throw new Error('useConfirm needs <ConfirmProvider> (app/layout.tsx)');
  return ask;
}

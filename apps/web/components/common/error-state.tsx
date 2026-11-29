'use client';

import type { ReactNode } from 'react';
import { AlertTriangle, RotateCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

/**
 * Something failed (0.100, UX P0-3; directive §24). It says three things:
 * what failed, whether trying again is safe, and what to do next. Retrying is
 * offered only when the caller says it is safe (a read), never for a write
 * whose outcome is unknown.
 */
export function ErrorState({ title, detail, retry, retrySafe = false, next, className, testId }: {
  /** What failed, in a sentence: "The device list could not be loaded." */
  title: string;
  /** The server's code or message, when there is one. */
  detail?: ReactNode;
  retry?: () => void;
  /** True only when repeating the request cannot change anything twice. */
  retrySafe?: boolean;
  /** What to do next, when retrying is not the answer. */
  next?: ReactNode;
  className?: string;
  testId?: string;
}) {
  return (
    <div role="alert" className={cn('rounded-md border border-status-critical-base/30 bg-status-critical-soft p-4 text-sm', className)} data-testid={testId}>
      <p className="flex items-center gap-2 font-medium text-status-critical">
        <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
        {title}
      </p>
      {detail && <div className="mt-1 text-foreground">{detail}</div>}
      <p className="mt-1 text-foreground">
        {retry && retrySafe ? 'Trying again is safe: it only reads.' : 'Check what happened before trying again.'}
      </p>
      {next && <div className="mt-1 text-foreground">{next}</div>}
      {retry && retrySafe && (
        <Button size="sm" variant="outline" className="mt-3" onClick={retry}>
          <RotateCw className="mr-1 h-4 w-4" aria-hidden="true" /> Try again
        </Button>
      )}
    </div>
  );
}

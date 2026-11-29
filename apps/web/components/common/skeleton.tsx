import { cn } from '@/lib/utils';

/**
 * A placeholder in the shape of what is loading (0.100, UX P0-3). It pulses
 * only without reduced motion, and the group says "Loading" to a screen
 * reader once, rather than every bar saying nothing.
 */
export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn('rounded-md bg-muted motion-safe:animate-pulse', className)} />;
}

/** Rows of skeleton lines with one accessible "Loading …". */
export function SkeletonRows({ rows = 3, label = 'Loading', className }: { rows?: number; label?: string; className?: string }) {
  return (
    <div role="status" className={cn('space-y-2', className)}>
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className={cn('h-4', i % 3 === 2 ? 'w-2/3' : 'w-full')} />)}
    </div>
  );
}

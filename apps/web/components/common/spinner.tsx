import { Loader2 } from 'lucide-react';
import { cn } from '@/lib/utils';

/**
 * A spinner that says what it is waiting for (0.100, UX P0-3, A-6). Under
 * reduced motion it stands still (and globals.css stills every other
 * animation); the words carry the meaning either way.
 */
export function Spinner({ label = 'Loading', className, showLabel = false }: { label?: string; className?: string; showLabel?: boolean }) {
  return (
    <span role="status" className="inline-flex items-center gap-2 text-sm text-muted-foreground">
      <Loader2 className={cn('h-4 w-4 animate-spin motion-reduce:animate-none', className)} aria-hidden="true" />
      <span className={showLabel ? undefined : 'sr-only'}>{label}</span>
    </span>
  );
}

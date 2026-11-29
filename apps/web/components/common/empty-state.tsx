import type { ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

/**
 * Nothing to show (0.100, UX P0-3; directive §24): what is empty, why that may
 * be, and the one thing to do about it. An empty list is not an error, so it
 * carries no status colour.
 */
export function EmptyState({ icon: Icon, title, description, action, className, testId }: {
  icon?: LucideIcon;
  title: string;
  description?: ReactNode;
  /** One next step, usually a Button or a Link. */
  action?: ReactNode;
  className?: string;
  testId?: string;
}) {
  return (
    <div className={cn('flex flex-col items-center gap-2 rounded-md border border-dashed px-6 py-10 text-center', className)} data-testid={testId}>
      {Icon && <Icon className="h-8 w-8 text-muted-foreground" aria-hidden="true" />}
      <p className="font-medium">{title}</p>
      {description && <div className="max-w-prose text-sm text-muted-foreground">{description}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

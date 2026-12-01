import * as React from 'react';
import { cn } from '@/lib/utils';

/**
 * Chrome moves keyboard focus into a date or time field's own segments and
 * does not match :focus-visible on the input, so these show their ring on
 * :focus (UX P1-17: the keyboard walk found no visible focus on them).
 */
const SEGMENTED = new Set(['time', 'date', 'datetime-local', 'month', 'week']);

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {}

const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, type, ...props }, ref) => {
    return (
      <input
        type={type}
        className={cn(
          'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background file:border-0 file:bg-transparent file:text-sm file:font-medium placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50',
          type && SEGMENTED.has(type) && 'focus:outline-none focus:ring-2 focus:ring-ring focus:ring-offset-2',
          className,
        )}
        ref={ref}
        {...props}
      />
    );
  },
);
Input.displayName = 'Input';

export { Input };

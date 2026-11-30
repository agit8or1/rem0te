/**
 * The one status badge (0.100, UX P0-3; directive §5). Six tones, one hue per
 * meaning, the same in both themes by construction (the status tokens), and
 * always a word: `label` is required, so a status is never colour alone (V-1).
 * A local badge function decides the tone from its own state and draws this.
 */

import type { HTMLAttributes, ReactNode } from 'react';
import { cn } from '@/lib/utils';

export const TONES = ['info', 'success', 'warning', 'critical', 'pending', 'unknown', 'neutral'] as const;
export type Tone = (typeof TONES)[number];

// Literal class names, so Tailwind sees each one.
const TONE_CLASS: Record<Tone, string> = {
  info: 'bg-status-info-soft text-status-info border-status-info-base/30',
  success: 'bg-status-success-soft text-status-success border-status-success-base/30',
  warning: 'bg-status-warning-soft text-status-warning border-status-warning-base/30',
  critical: 'bg-status-critical-soft text-status-critical border-status-critical-base/30',
  pending: 'bg-status-pending-soft text-status-pending border-status-pending-base/30',
  unknown: 'bg-status-unknown-soft text-status-unknown border-status-unknown-base/30',
  // Not a status: a plain fact (a kind, a source). Muted, never a status hue.
  neutral: 'bg-muted text-muted-foreground border-border',
};

/** The text classes alone, for a status word that is not a badge. */
export const TONE_TEXT: Record<Tone, string> = {
  info: 'text-status-info', success: 'text-status-success', warning: 'text-status-warning',
  critical: 'text-status-critical', pending: 'text-status-pending', unknown: 'text-status-unknown', neutral: 'text-muted-foreground',
};

/** A dot, bar or icon alone (3:1 against every surface). */
export const TONE_FILL: Record<Tone, string> = {
  info: 'bg-status-info-base', success: 'bg-status-success-base', warning: 'bg-status-warning-base',
  critical: 'bg-status-critical-base', pending: 'bg-status-pending-base', unknown: 'bg-status-unknown-base', neutral: 'bg-muted-foreground',
};

export function StatusBadge({ tone, label, icon, className, ...rest }: {
  tone: Tone;
  /** The status in words. Required: colour is never the only cue. */
  label: ReactNode;
  icon?: ReactNode;
} & Omit<HTMLAttributes<HTMLSpanElement>, 'children'>) {
  return (
    <span
      data-tone={tone}
      className={cn('inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium', TONE_CLASS[tone], className)}
      {...rest}
    >
      {icon}
      {label}
    </span>
  );
}

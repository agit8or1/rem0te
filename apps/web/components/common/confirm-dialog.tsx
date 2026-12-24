'use client';

import * as React from 'react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { reasonHintText, reasonState, type ReasonField } from '@/lib/reason-field';

interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  onConfirm: () => void;
  loading?: boolean;
  confirmLabel?: string;
  destructive?: boolean;
  /**
   * 0.249 (ux.patching-reason-prompts): a reason field, in place of
   * `window.prompt`. Controlled: the caller holds the text. The confirm button
   * stays disabled until `reasonState` says it may be sent.
   */
  reason?: { field: ReasonField; value: string; onChange: (value: string) => void };
  /** 0.279: more of the question (a labelled choice), drawn under the description. */
  children?: React.ReactNode;
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  onConfirm,
  loading = false,
  confirmLabel = 'Confirm',
  destructive = false,
  reason,
  children,
}: ConfirmDialogProps) {
  const id = React.useId();
  const state = reason ? reasonState(reason.value, reason.field) : null;
  // Say what is wrong only once something was typed: an empty required field is not an error yet.
  const showProblem = !!state && !state.ok && reason!.value.length > 0;
  const blocked = loading || (state !== null && !state.ok);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-testid="confirm-dialog" data-destructive={destructive ? 'yes' : 'no'}>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {children}
        {reason && state && (
          <div className="space-y-1.5" data-testid="confirm-reason">
            <Label htmlFor={`${id}-reason`}>{reason.field.label}{reason.field.required ? '' : ' (optional)'}</Label>
            <Textarea
              id={`${id}-reason`}
              data-testid="confirm-reason-input"
              value={reason.value}
              onChange={(e) => reason.onChange(e.target.value)}
              maxLength={reason.field.maxLength}
              required={reason.field.required}
              aria-required={reason.field.required}
              aria-invalid={showProblem}
              aria-describedby={`${id}-reason-hint${showProblem ? ` ${id}-reason-problem` : ''}`}
              rows={3}
            />
            <p id={`${id}-reason-hint`} className="text-xs text-muted-foreground" data-testid="confirm-reason-hint">
              {reason.field.hint ? `${reason.field.hint} ` : ''}{reasonHintText(reason.value, reason.field)}
            </p>
            {showProblem && <p id={`${id}-reason-problem`} className="text-xs text-status-critical" data-testid="confirm-reason-problem">{state.problem}</p>}
          </div>
        )}
        <DialogFooter>
          <Button
            variant="outline"
            onClick={() => onOpenChange(false)}
            disabled={loading}
          >
            Cancel
          </Button>
          <Button
            variant={destructive ? 'destructive' : 'default'}
            onClick={onConfirm}
            disabled={blocked}
            data-testid="confirm-dialog-confirm"
          >
            {loading ? 'Processing...' : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

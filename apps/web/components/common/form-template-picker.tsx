'use client';

/**
 * Optional form templates (0.114, UX P1-14), on the patch policy picker's
 * pattern (0.94). Choosing one shows what it would fill in; only "Fill in the
 * form" changes the form, and only through the caller's `onApply`. The picker
 * makes no request and saves nothing: the form's own button does that, with
 * its own confirmation and approval. Templates live in lib/form-templates.ts.
 */

import { useState } from 'react';
import { Button } from '@/components/ui/button';

export interface FormTemplate { id: string; label: string; why: string }

export function FormTemplatePicker<T extends FormTemplate>({ id, label, templates, preview, onApply, after }: {
  id: string;
  /** What the radio group is called, e.g. "Restart window template". */
  label: string;
  templates: readonly T[];
  preview: (t: T) => string[];
  onApply: (t: T) => void;
  /** What still needs doing after filling in, shown once applied. */
  after: string;
}) {
  const [chosen, setChosen] = useState('');
  const [applied, setApplied] = useState('');
  const t = templates.find((x) => x.id === chosen) ?? null;
  return (
    <fieldset className="space-y-2 rounded-md border p-3 text-xs" data-testid={`${id}-template`}>
      <legend className="px-1 font-medium">Start from a template (optional)</legend>
      <div className="flex flex-wrap gap-x-4 gap-y-1.5" role="radiogroup" aria-label={label}>
        {[{ id: '', label: 'No template' }, ...templates].map((x) => (
          <label key={x.id || 'none'} className="flex items-center gap-1.5">
            <input type="radio" name={`${id}-template`} value={x.id} checked={chosen === x.id} onChange={() => setChosen(x.id)} data-testid={`${id}-template-${x.id || 'none'}`} />
            {x.label}
          </label>
        ))}
      </div>
      {t && (
        <div className="space-y-2" data-testid={`${id}-template-preview`}>
          <p className="text-muted-foreground">{t.why}</p>
          <ul className="list-disc space-y-0.5 pl-5">
            {preview(t).map((l) => <li key={l}>{l}</li>)}
          </ul>
          <p className="text-muted-foreground">Filling in the form changes only what is listed above. You can change any of it afterwards, and nothing is saved until you use the form&apos;s own button.</p>
          <Button type="button" size="sm" variant="outline" data-testid={`${id}-template-apply`} onClick={() => { onApply(t); setApplied(t.id); }}>Fill in the form</Button>
          {applied === t.id && <p className="text-muted-foreground" data-testid={`${id}-template-applied`}>Filled in from {t.label}. {after}</p>}
        </div>
      )}
    </fieldset>
  );
}

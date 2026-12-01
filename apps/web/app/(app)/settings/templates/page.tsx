'use client';

/**
 * Templates and presets (0.109, UX P1-14; directive §20).
 *
 * A map of where Rem0te's templates live and where it has none yet, and the
 * directive's five starting presets as reading lists. The page makes no
 * request and changes nothing: every template is applied on the page that
 * owns the setting, with that page's preview, confirmation, approval and
 * audit (lib/templates-catalog.ts).
 */

import { useState } from 'react';
import Link from 'next/link';
import { ArrowLeft, ArrowRight } from 'lucide-react';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { CATEGORIES, STARTING_PRESETS, STATUS_LABEL, categoryById, type CategoryStatus } from '@/lib/templates-catalog';

const TONE: Record<CategoryStatus, Tone> = { available: 'success', not_yet: 'neutral', no_feature: 'unknown' };

export default function TemplatesPage() {
  const { user } = usePermissions();
  const [preset, setPreset] = useState<string>(STARTING_PRESETS[0].id);
  if (!user) return null;
  const p = STARTING_PRESETS.find((x) => x.id === preset) ?? STARTING_PRESETS[0];
  const count = CATEGORIES.filter((c) => c.status === 'available').length;
  return (
    <div className="space-y-4 p-4 md:p-6">
      <Link href="/settings" className="inline-flex items-center text-sm text-muted-foreground hover:underline">
        <ArrowLeft className="mr-1 h-4 w-4" />Settings
      </Link>
      <PageHeader
        title="Templates and presets"
        description="Where to start, and which templates exist. Nothing on this page changes a setting: each template is applied on its own page, where you preview it and confirm it, and none of them grants access or skips an approval."
      />

      <Card data-testid="tpl-presets">
        <CardHeader>
          <CardTitle className="text-base">Starting presets</CardTitle>
          <CardDescription>A suggested order for your kind of organisation. Each step opens the page where you make that choice.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <div className="flex flex-wrap gap-3" role="radiogroup" aria-label="Kind of organisation">
            {STARTING_PRESETS.map((x) => (
              <label key={x.id} className="flex items-center gap-1.5">
                <input type="radio" name="tpl-preset" value={x.id} checked={preset === x.id} onChange={() => setPreset(x.id)} data-testid={`tpl-preset-${x.id}`} />
                {x.label}
              </label>
            ))}
          </div>
          <p className="text-muted-foreground" data-testid="tpl-preset-who">{p.who}</p>
          <ol className="list-decimal space-y-1.5 pl-5" data-testid="tpl-preset-steps">
            {p.steps.map((s) => {
              const c = s.category ? categoryById(s.category) : undefined;
              return (
                <li key={s.text}>
                  {s.href ? <Link href={s.href} className="underline underline-offset-2">{s.text}</Link> : s.text}
                  {c && c.status !== 'available' && <span className="text-muted-foreground"> ({STATUS_LABEL[c.status].toLowerCase()}: set it by hand)</span>}
                </li>
              );
            })}
          </ol>
        </CardContent>
      </Card>

      <Card data-testid="tpl-categories">
        <CardHeader>
          <CardTitle className="text-base">Templates by area</CardTitle>
          <CardDescription>{count} of {CATEGORIES.length} areas have a template today. The rest say what you set by hand instead, or why there is nothing to template.</CardDescription>
        </CardHeader>
        <CardContent>
          <ul className="divide-y rounded-md border text-sm">
            {CATEGORIES.map((c) => (
              <li key={c.id} className="space-y-1 p-3" data-category={c.id} data-status={c.status}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{c.label}</span>
                  <StatusBadge tone={TONE[c.status]} label={STATUS_LABEL[c.status]} />
                  {c.href && (
                    <Link href={c.href} className="ml-auto inline-flex items-center text-xs underline underline-offset-2">
                      {c.where ?? 'Open'}<ArrowRight className="ml-1 h-3 w-3" aria-hidden />
                    </Link>
                  )}
                </div>
                <p className="text-xs text-muted-foreground">{c.text}</p>
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}

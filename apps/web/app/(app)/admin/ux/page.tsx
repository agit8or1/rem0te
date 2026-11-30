'use client';

/**
 * The design system's showcase (0.99, UX P0-2): every colour variable, the
 * status colours and every shared component, drawn in the theme and density
 * that are on. Platform Admin only. Fixture text only: this page makes no
 * request of its own, and its theme switch is the console's own (the browser's
 * theme store), so nothing it does reaches the server.
 */

import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Clock, HelpCircle, Info, XCircle } from 'lucide-react';
import { usePermissions } from '@/lib/auth';
import { useTheme } from '@/lib/theme-provider';
import { useToast } from '@/hooks/use-toast';
import {
  contrast, cssColorToRgb, required, rgbToHex, STATUS_WORD, STATUSES, SWATCH_GROUPS, type Status, type Swatch,
} from '@/lib/design-showcase';
import { PageHeader } from '@/components/common/page-header';
import { ScrollRegion } from '@/components/common/scroll-region';
import { ConfirmDialog } from '@/components/common/confirm-dialog';
import { MeterGauge } from '@/components/common/gauge';
import { StatusBadge, TONES } from '@/components/common/status-badge';
import { EmptyState } from '@/components/common/empty-state';
import { ErrorState } from '@/components/common/error-state';
import { SkeletonRows } from '@/components/common/skeleton';
import { Spinner } from '@/components/common/spinner';
import { useConfirm } from '@/components/providers/confirm-provider';
import { Inbox } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Progress } from '@/components/ui/progress';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Separator } from '@/components/ui/separator';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Textarea } from '@/components/ui/textarea';

const STATUS_ICON: Record<Status, typeof Info> = { info: Info, success: CheckCircle2, warning: AlertTriangle, critical: XCircle, pending: Clock, unknown: HelpCircle };
// Literal class names, so Tailwind sees each one.
const STATUS_CLASS: Record<Status, { text: string; soft: string; base: string }> = {
  info: { text: 'text-status-info', soft: 'bg-status-info-soft', base: 'bg-status-info-base' },
  success: { text: 'text-status-success', soft: 'bg-status-success-soft', base: 'bg-status-success-base' },
  warning: { text: 'text-status-warning', soft: 'bg-status-warning-soft', base: 'bg-status-warning-base' },
  critical: { text: 'text-status-critical', soft: 'bg-status-critical-soft', base: 'bg-status-critical-base' },
  pending: { text: 'text-status-pending', soft: 'bg-status-pending-soft', base: 'bg-status-pending-base' },
  unknown: { text: 'text-status-unknown', soft: 'bg-status-unknown-soft', base: 'bg-status-unknown-base' },
};

/** The variables as this page renders them, re-read whenever the theme changes. */
function useVars(names: string[], key: string) {
  const [vals, setVals] = useState<Record<string, string>>({});
  useEffect(() => {
    // After the theme class lands on <html>.
    const id = requestAnimationFrame(() => {
      const cs = getComputedStyle(document.documentElement);
      setVals(Object.fromEntries(names.map((n) => [n, cs.getPropertyValue(`--${n}`).trim()])));
    });
    return () => cancelAnimationFrame(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return vals;
}

function SwatchRow({ s, vals }: { s: Swatch; vals: Record<string, string> }) {
  const rgb = cssColorToRgb(vals[s.name] ?? '');
  const on = s.on ? cssColorToRgb(vals[s.on] ?? '') : null;
  const r = rgb && on ? contrast(rgb, on) : null;
  const need = required(s);
  const ok = r === null || need === null ? null : r >= need;
  const style = s.kind === 'text' ? { color: `hsl(var(--${s.name}))` } : { background: `hsl(var(--${s.name}))` };
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm" data-testid={`ux-swatch-${s.name}`}>
      {s.kind === 'text'
        ? <span className="w-10 text-center text-base font-semibold" style={style} aria-hidden="true">Aa</span>
        : <span className="h-8 w-10 shrink-0 rounded border" style={s.kind === 'line' ? { borderColor: `hsl(var(--${s.name}))`, borderWidth: 3 } : style} aria-hidden="true">
            {s.kind === 'fill' && <span className="flex h-full items-center justify-center text-xs font-semibold" style={{ color: `hsl(var(--${s.on}))` }}>Aa</span>}
          </span>}
      <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <span className="font-medium">{s.label}</span>{' '}
        <code className="text-xs text-muted-foreground">--{s.name}</code>
      </span>
      <code className="text-xs">{rgb ? rgbToHex(rgb) : '…'}</code>
      {r !== null && (
        <span className={`w-24 text-right text-xs ${ok === false ? 'text-status-critical' : 'text-muted-foreground'}`} title={need ? `Needs ${need}:1 on --${s.on}` : `On --${s.on}; decorative, no floor`}>
          {r.toFixed(1)}:1{need ? (ok ? ' · AA' : ' · fails') : ''}
        </span>
      )}
    </li>
  );
}

export default function DesignShowcasePage() {
  const { isPlatformAdmin, isLoading } = usePermissions();
  const { theme, setTheme, resolvedTheme } = useTheme();
  const { toast } = useToast();
  const [density, setDensity] = useState<'comfortable' | 'compact'>('comfortable');
  const [confirmOpen, setConfirmOpen] = useState(false);
  const confirmAsk = useConfirm();
  const names = [...new Set([
    ...SWATCH_GROUPS.flatMap((g) => g.swatches.flatMap((s) => [s.name, ...(s.on ? [s.on] : [])])),
    ...STATUSES.flatMap((st) => [`status-${st}`, `status-${st}-soft`, `status-${st}-base`]),
  ])];
  const vals = useVars(names, `${resolvedTheme}`);

  if (isLoading) return null;
  if (!isPlatformAdmin) {
    return <div className="p-6"><p className="text-sm text-muted-foreground" data-testid="ux-not-admin">The design system&apos;s showcase is for Platform Admins.</p></div>;
  }

  return (
    <div className="min-w-0 space-y-6 p-4 sm:p-6" data-density={density} data-testid="ux-showcase">
      <PageHeader
        title="Design system"
        description="Every colour, status and shared component, as they render in the theme and density that are on. Fixture text only: nothing here reads or changes anything on the server."
      />

      <div className="flex flex-wrap items-center gap-2" data-testid="ux-controls">
        <span className="text-sm text-muted-foreground">Theme</span>
        {(['light', 'dark', 'system'] as const).map((t) => (
          <Button key={t} size="sm" variant={theme === t ? 'default' : 'outline'} aria-pressed={theme === t} onClick={() => setTheme(t)} data-testid={`ux-theme-${t}`}>
            {t === 'system' ? 'Follow the system' : t === 'light' ? 'Light' : 'Dark'}
          </Button>
        ))}
        <span className="ml-4 text-sm text-muted-foreground">Density</span>
        {(['comfortable', 'compact'] as const).map((d) => (
          <Button key={d} size="sm" variant={density === d ? 'default' : 'outline'} aria-pressed={density === d} onClick={() => setDensity(d)} data-testid={`ux-density-${d}`}>
            {d === 'compact' ? 'Compact' : 'Comfortable'}
          </Button>
        ))}
        <span className="text-xs text-muted-foreground">The theme is the console&apos;s own setting in this browser. Density here previews this page only; yours is in the profile menu.</span>
      </div>

      <section className="grid gap-4 lg:grid-cols-2" aria-label="Colour variables">
        {SWATCH_GROUPS.map((g) => (
          <Card key={g.title}>
            <CardHeader className="pb-2"><CardTitle className="text-base">{g.title}</CardTitle></CardHeader>
            <CardContent><ul className="space-y-2">{g.swatches.map((s) => <SwatchRow key={`${g.title}-${s.name}`} s={s} vals={vals} />)}</ul></CardContent>
          </Card>
        ))}
      </section>

      <Card data-testid="ux-statuses">
        <CardHeader className="pb-2"><CardTitle className="text-base">Status colours</CardTitle></CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="text-muted-foreground">
            One hue per meaning. <code className="text-xs">text-status-*</code> is for words, <code className="text-xs">bg-status-*-soft</code> the tint behind them,
            <code className="text-xs"> bg-status-*-base</code> a fill, icon or bar. A status is never colour alone: it always has a word or an accessible name.
          </p>
          <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {STATUSES.map((st) => {
              const Icon = STATUS_ICON[st];
              const t = cssColorToRgb(vals[`status-${st}`] ?? ''), so = cssColorToRgb(vals[`status-${st}-soft`] ?? '');
              return (
                <li key={st} className={`flex items-center gap-2 rounded-md px-3 py-2 ${STATUS_CLASS[st].soft}`} data-testid={`ux-status-${st}`}>
                  <span className={`h-6 w-1 shrink-0 rounded ${STATUS_CLASS[st].base}`} aria-hidden="true" />
                  <Icon className={`h-4 w-4 shrink-0 ${STATUS_CLASS[st].text}`} aria-hidden="true" />
                  <span className={`font-medium ${STATUS_CLASS[st].text}`}>{STATUS_WORD[st]}</span>
                  <code className="ml-auto text-xs text-foreground">{st}</code>
                  {t && so && <span className="text-xs text-foreground">{contrast(t, so).toFixed(1)}:1</span>}
                </li>
              );
            })}
          </ul>
        </CardContent>
      </Card>

      <Card data-testid="ux-feedback">
        <CardHeader className="pb-2"><CardTitle className="text-base">Status badges, empty, error and loading</CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2" data-testid="ux-status-badges">
            {TONES.map((t) => <StatusBadge key={t} tone={t} label={t === 'neutral' ? 'Neutral (not a status)' : STATUS_WORD[t]} />)}
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <EmptyState icon={Inbox} title="No support requests" description="Requests people open from the tray appear here. Nothing is waiting." action={<Button size="sm" variant="outline">Open the tray guide</Button>} />
            <ErrorState title="The device list could not be loaded." detail="502 BAD_GATEWAY" retrySafe retry={() => undefined} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <SkeletonRows rows={4} label="Loading the sample list" />
            <div className="space-y-2">
              <Spinner label="Reading the sample" showLabel />
              <Button variant="outline" size="sm" data-testid="ux-ask" onClick={async () => { const ok = await confirmAsk({ title: 'Revoke the sample key?', description: 'Fixture text: nothing is revoked.', confirmLabel: 'Revoke', destructive: true }); toast({ title: ok ? 'Confirmed' : 'Cancelled', description: 'Fixture text.' }); }}>
                Ask with useConfirm
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">Buttons</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-2">
              <Button>Primary</Button>
              <Button variant="secondary">Secondary</Button>
              <Button variant="outline">Outline</Button>
              <Button variant="ghost">Ghost</Button>
              <Button variant="link">Link</Button>
              <Button variant="destructive">Destructive</Button>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm">Small</Button>
              <Button size="lg">Large</Button>
              <Button size="icon" variant="outline" aria-label="Information"><Info className="h-4 w-4" /></Button>
              <Button disabled>Disabled</Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">Badges</CardTitle></CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            <Badge>Default</Badge>
            <Badge variant="secondary">Secondary</Badge>
            <Badge variant="outline">Outline</Badge>
            <Badge variant="success">Success</Badge>
            <Badge variant="warning">Warning</Badge>
            <Badge variant="destructive">Destructive</Badge>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">Form controls</CardTitle></CardHeader>
          <CardContent className="space-y-3">
            <div className="space-y-1.5">
              <Label htmlFor="ux-name">Device name</Label>
              <Input id="ux-name" defaultValue="HARB-DISPATCH-01" />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ux-disabled">Disabled</Label>
              <Input id="ux-disabled" disabled defaultValue="Cannot be changed" />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ux-error">With an error</Label>
              <Input id="ux-error" aria-invalid="true" aria-describedby="ux-error-text" defaultValue="not a hostname" />
              <p id="ux-error-text" className="text-sm text-destructive">Use letters, digits and hyphens only.</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ux-select">Customer</Label>
              <Select defaultValue="harbor">
                <SelectTrigger id="ux-select"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="harbor">Harbor Logistics</SelectItem>
                  <SelectItem value="cedar">Cedar Dental</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ux-notes">Notes</Label>
              <Textarea id="ux-notes" defaultValue="Replaced the disk on Tuesday." />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2"><CardTitle className="text-base">Feedback and overlays</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <MeterGauge label="Disk C:" percent={72} detail="172 GB of 238 GB" />
            <div className="space-y-1">
              <p className="text-sm">Install progress</p>
              <Progress value={40} aria-label="Install progress" />
            </div>
            <Separator />
            <div className="flex flex-wrap gap-2">
              <Dialog>
                <DialogTrigger asChild><Button variant="outline">Open a dialog</Button></DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>A dialog</DialogTitle>
                    <DialogDescription>Fixture text. Close it with Escape, the button or outside it.</DialogDescription>
                  </DialogHeader>
                  <DialogFooter><Button>Done</Button></DialogFooter>
                </DialogContent>
              </Dialog>
              <Button variant="outline" onClick={() => setConfirmOpen(true)}>Ask to confirm</Button>
              <ConfirmDialog open={confirmOpen} onOpenChange={setConfirmOpen} title="Remove this rule?" description="Fixture text: nothing is removed." confirmLabel="Remove" destructive onConfirm={() => setConfirmOpen(false)} />
              <DropdownMenu>
                <DropdownMenuTrigger asChild><Button variant="outline">A menu</Button></DropdownMenuTrigger>
                <DropdownMenuContent>
                  <DropdownMenuItem>Open</DropdownMenuItem>
                  <DropdownMenuItem>Copy the reference</DropdownMenuItem>
                  <DropdownMenuItem data-testid="ux-menu-confirm" onClick={async () => { const ok = await confirmAsk({ title: 'Remove the sample?', description: 'Asked from a menu item. Fixture text: nothing is removed.', confirmLabel: 'Remove', destructive: true }); toast({ title: ok ? 'Confirmed' : 'Cancelled', description: 'Fixture text.' }); }}>Remove (asks first)</DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
              <Button variant="outline" onClick={() => toast({ title: 'Saved', description: 'Fixture text: nothing was saved.' })}>Show a toast</Button>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="pb-2"><CardTitle className="text-base">Tabs, a table that scrolls, and type</CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <Tabs defaultValue="one">
            <TabsList>
              <TabsTrigger value="one">Overview</TabsTrigger>
              <TabsTrigger value="two">History</TabsTrigger>
            </TabsList>
            <TabsContent value="one" className="text-sm text-muted-foreground">The first tab&apos;s content.</TabsContent>
            <TabsContent value="two" className="text-sm text-muted-foreground">The second tab&apos;s content.</TabsContent>
          </Tabs>
          <ScrollRegion label="Sample table" className="overflow-x-auto rounded-md border">
            <table className="w-full min-w-[48rem] text-sm">
              <thead><tr className="border-b bg-muted/50 text-left">{['Device', 'Customer', 'Status', 'Last seen', 'Agent', 'Operating system'].map((h) => <th key={h} className="px-3 py-2 font-medium">{h}</th>)}</tr></thead>
              <tbody>
                {[['HARB-DISPATCH-01', 'Harbor Logistics', 'success', '2 min ago', 'Signed 0.97.0', 'Windows 11 Pro'], ['CEDAR-FRONT-02', 'Cedar Dental', 'warning', '6 h ago', 'Signed 0.96.0', 'Windows 10 Pro']].map((r) => (
                  <tr key={r[0]} className="border-b last:border-0">
                    <td className="px-3 py-2 font-medium">{r[0]}</td>
                    <td className="px-3 py-2">{r[1]}</td>
                    <td className={`px-3 py-2 ${STATUS_CLASS[r[2] as Status].text}`}>{STATUS_WORD[r[2] as Status]}</td>
                    <td className="px-3 py-2 text-muted-foreground">{r[3]}</td>
                    <td className="px-3 py-2">{r[4]}</td>
                    <td className="px-3 py-2">{r[5]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          <div className="space-y-1" data-testid="ux-type">
            <p className="text-2xl font-semibold">Page title, 24 px semibold</p>
            <p className="text-lg font-semibold">Section, 18 px semibold</p>
            <p className="text-base">Body large, 16 px</p>
            <p className="text-sm">Body, 14 px</p>
            <p className="text-xs text-muted-foreground">Caption, 12 px: the smallest text the console uses</p>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

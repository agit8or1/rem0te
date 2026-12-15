'use client';

import { useCurrentUser, usePermissions } from '@/lib/auth';
import { useState, FormEvent } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { platformApi } from '@/lib/api-client';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useToast } from '@/hooks/use-toast';
import { inkOn } from '@/lib/contrast';
import { ReportBrandingCard } from '@/components/reports/report-branding-card';
import { LogoField } from '@/components/settings/logo-field';

export default function BrandingPage() {
  const { toast } = useToast();
  const qc = useQueryClient();

  // 0.108 (F-20): the shell's own read of /auth/me, not a second one under another key.
  const { data: me } = useCurrentUser();
  // 0.114: branding is the platform's (PATCH /platform/:id/branding is a Platform Admin's), not a customer's.
  const { isPlatformAdmin } = usePermissions();

  const tenantId: string = me?.tenantId ?? '';

  const { data: tenant } = useQuery({
    queryKey: ['platform', tenantId], // 0.108 (F-20): the sidebar's key (brand-accent.ts), one fetch
    queryFn: () => platformApi.get(tenantId).then((r) => r.data?.data),
    enabled: !!tenantId && isPlatformAdmin,
  });

  const [form, setForm] = useState({
    portalTitle: '',
    logoUrl: '',
    accentColor: '#3B82F6',
    supportEmail: '',
    supportPhone: '',
    footerText: '',
  });

  // Refilled from each new read of the platform. 0.198.2: during render, from
  // the last read seen, rather than in an effect.
  const [seenTenant, setSeenTenant] = useState<typeof tenant>(undefined);
  // 0.199 (§193): the logo is sent only when changed here, so saving the rest
  // never clears a stored pre-0.199 link the read no longer shows.
  const [logoChanged, setLogoChanged] = useState(false);
  const [logoNeedsUpload, setLogoNeedsUpload] = useState(false);
  if (seenTenant !== tenant) {
    setSeenTenant(tenant);
    if (tenant) {
      const branding = (tenant as Record<string, unknown>).branding as Record<string, unknown> | null;
      setLogoChanged(false);
      setLogoNeedsUpload(branding?.logoNeedsUpload === true);
      if (branding) {
        setForm({
          portalTitle: (branding.portalTitle as string) ?? '',
          logoUrl: (branding.logoUrl as string) ?? '',
          accentColor: (branding.accentColor as string) ?? '#3B82F6',
          supportEmail: (branding.supportEmail as string) ?? '',
          supportPhone: (branding.supportPhone as string) ?? '',
          footerText: (branding.footerText as string) ?? '',
        });
      }
    }
  }

  const updateMutation = useMutation({
    mutationFn: () =>
      platformApi.updateBranding(tenantId, {
        portalTitle: form.portalTitle || undefined,
        ...(logoChanged ? { logoUrl: form.logoUrl || null } : {}),
        accentColor: form.accentColor || undefined,
        supportEmail: form.supportEmail || null,
        supportPhone: form.supportPhone || null,
        footerText: form.footerText || null,
      }),
    onSuccess: () => {
      toast({ title: 'Branding saved' });
      qc.invalidateQueries({ queryKey: ['platform', tenantId] });
    },
    onError: () => toast({ title: 'Error', variant: 'destructive' }),
  });

  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground" data-testid="branding-admin-only">The portal&apos;s branding is set by a Platform Admin.</div>;

  return (
    <div className="p-6 space-y-6 max-w-2xl">
      <PageHeader title="Branding" description="Customize your portal appearance" />

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Form */}
        <Card>
          <CardHeader><CardTitle className="text-sm">Brand settings</CardTitle></CardHeader>
          <CardContent>
            <form
              onSubmit={(e: FormEvent) => { e.preventDefault(); updateMutation.mutate(); }}
              className="space-y-4"
            >
              <div className="space-y-2">
                <Label htmlFor="portal-title">Portal title</Label>
                <Input
                  id="portal-title"
                  value={form.portalTitle}
                  onChange={(e) => setForm((f) => ({ ...f, portalTitle: e.target.value }))}
                  placeholder="My Support Portal"
                />
              </div>
              <LogoField tenantId={tenantId} value={form.logoUrl} needsUpload={logoNeedsUpload}
                onChange={(url) => { setForm((f) => ({ ...f, logoUrl: url })); setLogoChanged(true); }} />
              <div className="space-y-2">
                <Label htmlFor="accent-color">Accent color</Label>
                <div className="flex gap-2">
                  <input
                    type="color"
                    aria-label="Pick the accent colour"
                    value={form.accentColor}
                    onChange={(e) => setForm((f) => ({ ...f, accentColor: e.target.value }))}
                    className="h-10 w-12 rounded border cursor-pointer"
                  />
                  <Input
                    id="accent-color"
                    value={form.accentColor}
                    onChange={(e) => setForm((f) => ({ ...f, accentColor: e.target.value }))}
                    placeholder="#3B82F6"
                    maxLength={7}
                  />
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="support-email">Support email</Label>
                <Input
                  id="support-email"
                  type="email"
                  value={form.supportEmail}
                  onChange={(e) => setForm((f) => ({ ...f, supportEmail: e.target.value }))}
                  placeholder="support@example.com"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="support-phone">Support phone</Label>
                <Input
                  id="support-phone"
                  value={form.supportPhone}
                  onChange={(e) => setForm((f) => ({ ...f, supportPhone: e.target.value }))}
                  placeholder="+1-555-0100"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="footer-text">Footer text</Label>
                <Input
                  id="footer-text"
                  value={form.footerText}
                  onChange={(e) => setForm((f) => ({ ...f, footerText: e.target.value }))}
                  placeholder="© 2025 My MSP. All rights reserved."
                />
              </div>
              <Button type="submit" disabled={updateMutation.isPending}>
                {updateMutation.isPending ? 'Saving…' : 'Save branding'}
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Preview */}
        <Card>
          <CardHeader><CardTitle className="text-sm">Preview</CardTitle></CardHeader>
          <CardContent>
            <div
              className="rounded-lg border overflow-hidden"
              style={{ '--preview-accent': form.accentColor } as React.CSSProperties}
            >
              {/* Mock portal header */}
              <div
                className="px-4 py-3 flex items-center gap-3"
                style={{ backgroundColor: form.accentColor }}
              >
                {form.logoUrl && (
                  <img
                    src={form.logoUrl}
                    alt="Logo"
                    className="h-8 w-auto object-contain"
                    onError={(e) => { (e.target as HTMLImageElement).style.display = 'none'; }}
                  />
                )}
                {/* The ink the portal itself uses on this accent (§54), not a fixed white. */}
                <span className={`font-semibold text-sm ${inkOn(form.accentColor) ? '' : 'text-white'}`} style={{ color: inkOn(form.accentColor) ?? undefined }}>
                  {form.portalTitle || 'Support portal'}
                </span>
              </div>
              <div className="p-4 bg-background">
                <p className="text-sm text-muted-foreground">Portal content preview</p>
                {form.supportEmail && (
                  <p className="text-xs text-muted-foreground mt-2">
                    Support: {form.supportEmail}
                  </p>
                )}
              </div>
              {form.footerText && (
                <div className="px-4 py-2 bg-muted text-xs text-muted-foreground border-t">
                  {form.footerText}
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </div>
      {/* 0.131 (sec.reports): the name and logo printed on PDF reports, stored by Rem0te (never a URL). */}
      <ReportBrandingCard />
    </div>
  );
}

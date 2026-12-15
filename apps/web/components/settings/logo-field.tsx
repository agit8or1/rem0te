'use client';

import { useRef, useState } from 'react';
import { platformApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { apiError } from '@/components/security-controls/shared';

/**
 * The portal logo: uploaded to this server, never linked from another site
 * (0.199.0, sec.csp-image-origins, §193). The console's img-src is 'self' data:
 * blob:, so the only logo a page can show is one PATCH
 * /platform/:id/branding/logo stored here.
 *
 * `needsUpload`: the platform read says a logo is stored that pages no longer
 * show (a link saved before 0.199). The stored link is kept until a logo is
 * uploaded or removed here; saving the rest of the form leaves it alone.
 */
export function LogoField({ tenantId, value, needsUpload, onChange }: {
  tenantId: string;
  value: string;
  needsUpload: boolean;
  onChange: (url: string) => void;
}) {
  const { toast } = useToast();
  const input = useRef<HTMLInputElement>(null);
  const [uploading, setUploading] = useState(false);
  const upload = async (file: File | undefined) => {
    if (!file || !tenantId) return;
    setUploading(true);
    try {
      const res = await platformApi.uploadLogo(tenantId, file);
      const url: string | undefined = res.data?.data?.url;
      if (url) { onChange(url); toast({ title: 'Logo uploaded. Save to use it.' }); }
    } catch (e) {
      toast({ title: 'Upload failed', description: apiError(e).message, variant: 'destructive' });
    } finally {
      setUploading(false);
      if (input.current) input.current.value = '';
    }
  };
  return (
    <div className="space-y-2" data-testid="logo-field">
      <Label htmlFor="logo-upload">Logo</Label>
      {needsUpload && !value && (
        <p className="rounded-md border border-status-warning-base bg-status-warning-soft p-2 text-xs text-status-warning" data-testid="logo-needs-upload">
          The saved logo is a link to an image on another site, which the portal no longer loads. Upload the image here to show a logo again.
        </p>
      )}
      <div className="flex items-center gap-3">
        {value && (
          <img src={value} alt="Current logo" className="h-10 w-auto max-w-[80px] rounded border bg-muted object-contain p-1" />
        )}
        <Button type="button" variant="outline" size="sm" disabled={uploading || !tenantId} onClick={() => input.current?.click()}>
          {uploading ? 'Uploading…' : value ? 'Replace logo' : 'Upload logo'}
        </Button>
        {value && (
          <Button type="button" variant="ghost" size="sm" className="text-muted-foreground" onClick={() => onChange('')}>
            Remove
          </Button>
        )}
      </div>
      <input
        id="logo-upload"
        ref={input}
        type="file"
        accept="image/jpeg,image/png,image/gif,image/webp"
        className="sr-only"
        tabIndex={-1}
        aria-label="Choose a logo image to upload"
        onChange={(e) => upload(e.target.files?.[0])}
      />
      <p className="text-xs text-muted-foreground">JPEG, PNG, GIF or WebP, up to 2 MB, uploaded to this server.</p>
    </div>
  );
}

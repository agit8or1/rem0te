'use client';

/**
 * Report branding (0.131, sec.reports): the MSP name and logo printed in the
 * header of a PDF report, and nowhere else. A Platform Admin's
 * (GET/PUT/DELETE /report-branding, guarded on the server). The logo is
 * uploaded here and stored by Rem0te: a PNG or JPEG, judged by its content,
 * never a URL. There is no preview image: the server serves the logo only
 * inside a report, so "Download PDF" in the Security & Compliance Center is
 * the preview.
 */
import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api-client';
import { useToast } from '@/hooks/use-toast';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { refusalMessage } from '@/components/endpoints/list/api';

interface ReportBranding {
  name: string | null;
  logo: { type: string; bytes: number; sha256: string; width: number; height: number } | null;
  updatedAt: string | null;
}

export function ReportBrandingCard() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['report-branding'], queryFn: () => api.get('/report-branding').then((r) => r.data?.data as ReportBranding) });
  const [name, setName] = React.useState('');
  const [file, setFile] = React.useState<File | null>(null);
  const fileRef = React.useRef<HTMLInputElement>(null);
  // Refilled from each new read. 0.198.2: during render, from the last read seen, not in an effect.
  const [seenData, setSeenData] = React.useState<ReportBranding | undefined>(undefined);
  if (seenData !== q.data) { setSeenData(q.data); if (q.data) setName(q.data.name ?? ''); }
  const done = (title: string) => { toast({ title }); void qc.invalidateQueries({ queryKey: ['report-branding'] }); };
  const fail = async (e: unknown, title: string) => toast({ title, description: await refusalMessage(e, 'The change was refused.'), variant: 'destructive' });

  const saveName = useMutation({
    mutationFn: () => api.put('/report-branding/name', { name: name.trim() || null }),
    onSuccess: () => done('Report name saved'),
    onError: (e) => fail(e, 'Name not saved'),
  });
  const upload = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append('logo', file!);
      return api.put('/report-branding/logo', fd, { headers: { 'Content-Type': 'multipart/form-data' } });
    },
    onSuccess: () => { setFile(null); if (fileRef.current) fileRef.current.value = ''; done('Report logo saved'); },
    onError: (e) => fail(e, 'Logo refused'),
  });
  const remove = useMutation({
    mutationFn: () => api.delete('/report-branding/logo'),
    onSuccess: () => done('Report logo removed'),
    onError: (e) => fail(e, 'Logo not removed'),
  });

  const logo = q.data?.logo;
  return (
    <Card data-testid="report-branding">
      <CardHeader>
        <CardTitle className="text-sm">Report branding</CardTitle>
        <p className="text-xs text-muted-foreground">Your name and logo at the top of PDF reports (Security &amp; Compliance), as &quot;Prepared by&quot;. Shown on reports only, for every customer.</p>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); saveName.mutate(); }}>
          <Label htmlFor="report-branding-name">Name on reports</Label>
          <div className="flex gap-2">
            <Input id="report-branding-name" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} placeholder="Your MSP's name" />
            <Button type="submit" variant="outline" disabled={saveName.isPending || !q.data}>Save name</Button>
          </div>
          <p className="text-xs text-muted-foreground">Up to 80 characters. Leave it empty and save to print no name.</p>
        </form>
        <div className="space-y-2">
          <Label htmlFor="report-branding-logo">Logo on reports</Label>
          <p className="text-xs text-muted-foreground" data-testid="report-branding-logo-state">
            {logo ? `${logo.type === 'image/png' ? 'PNG' : 'JPEG'}, ${logo.width} × ${logo.height} pixels, ${Math.ceil(logo.bytes / 1024)} KB.` : 'No logo. Reports print the name only.'}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <input id="report-branding-logo" ref={fileRef} type="file" accept="image/png,image/jpeg" className="text-sm" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
            <Button type="button" variant="outline" disabled={!file || upload.isPending} onClick={() => upload.mutate()}>Upload logo</Button>
            {logo && <Button type="button" variant="ghost" disabled={remove.isPending} onClick={() => remove.mutate()}>Remove logo</Button>}
          </div>
          <p className="text-xs text-muted-foreground">PNG or JPEG, at most 256 KB and 2000 pixels a side. SVG, GIF and WebP are not accepted. The logo is stored by Rem0te and never loaded from a web address.</p>
        </div>
      </CardContent>
    </Card>
  );
}

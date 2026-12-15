'use client';

/**
 * A customer's report branding (0.135, sec.reports-customer-branding): the
 * customer's own name and logo on its own Security & Compliance report, in
 * place of the MSP's (whose name stays in the footer as "Prepared by").
 * A Business Owner of the customer or a Platform Admin
 * (GET/PUT/DELETE /report-branding/customers/:id, guarded on the server);
 * for anyone else the read is refused and the card is not drawn.
 *
 * The preview is built in this browser from the file just chosen (an object
 * URL of its bytes), before it is uploaded: the server never serves a stored
 * logo, so "Download PDF" in the Security & Compliance Center shows the one
 * on file.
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

interface CustomerReportBranding {
  customerId: string;
  name: string | null;
  logo: { type: string; bytes: number; sha256: string; width: number; height: number } | null;
  updatedAt: string | null;
  mspName: string | null;
}

const MAX_BYTES = 262_144;

export function CustomerReportBrandingCard({ businessId }: { businessId: string }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const key = ['customer-report-branding', businessId];
  const q = useQuery({
    queryKey: key,
    queryFn: () => api.get(`/report-branding/customers/${encodeURIComponent(businessId)}`).then((r) => r.data?.data as CustomerReportBranding),
    retry: false,
  });
  const [name, setName] = React.useState('');
  const [file, setFile] = React.useState<File | null>(null);
  const [preview, setPreview] = React.useState<string | null>(null);
  const fileRef = React.useRef<HTMLInputElement>(null);
  // The name follows each read from the server, during render rather than in an effect (0.198.2).
  const [seen, setSeen] = React.useState<CustomerReportBranding | undefined>(undefined);
  if (q.data !== seen) {
    setSeen(q.data);
    if (q.data) setName(q.data.name ?? '');
  }
  // The preview is the chosen file's own bytes, in this browser only; made when the file is chosen,
  // released when it changes or the card goes.
  const chooseFile = (file: File | null) => { setFile(file); setPreview(file ? URL.createObjectURL(file) : null); };
  React.useEffect(() => { const url = preview; return () => { if (url) URL.revokeObjectURL(url); }; }, [preview]);
  const done = (title: string) => { toast({ title }); void qc.invalidateQueries({ queryKey: key }); };
  const fail = async (e: unknown, title: string) => toast({ title, description: await refusalMessage(e, 'The change was refused.'), variant: 'destructive' });
  const clearFile = () => { chooseFile(null); if (fileRef.current) fileRef.current.value = ''; };

  const saveName = useMutation({
    mutationFn: () => api.put(`/report-branding/customers/${encodeURIComponent(businessId)}/name`, { name: name.trim() || null }),
    onSuccess: () => done('Report name saved'),
    onError: (e) => fail(e, 'Name not saved'),
  });
  const upload = useMutation({
    mutationFn: () => {
      const fd = new FormData();
      fd.append('logo', file!);
      return api.put(`/report-branding/customers/${encodeURIComponent(businessId)}/logo`, fd, { headers: { 'Content-Type': 'multipart/form-data' } });
    },
    onSuccess: () => { clearFile(); done('Report logo saved'); },
    onError: (e) => fail(e, 'Logo refused'),
  });
  const remove = useMutation({
    mutationFn: () => api.delete(`/report-branding/customers/${encodeURIComponent(businessId)}/logo`),
    onSuccess: () => done('Report logo removed'),
    onError: (e) => fail(e, 'Logo not removed'),
  });

  // Refused (not a Business Owner of this customer, nor a Platform Admin): nothing to show or change.
  if (q.isError || !q.data) return null;
  const logo = q.data.logo;
  const tooBig = !!file && file.size > MAX_BYTES;
  return (
    <Card data-testid="customer-report-branding">
      <CardHeader>
        <CardTitle className="text-sm">Report branding for this customer</CardTitle>
        <p className="text-xs text-muted-foreground">
          This customer&apos;s own name and logo at the top of its Security &amp; Compliance PDF reports, in place of the MSP&apos;s.
          {q.data.mspName ? <> The footer still says &quot;Prepared by {q.data.mspName}&quot;.</> : null} Leave both empty to use the MSP&apos;s branding.
        </p>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); saveName.mutate(); }}>
          <Label htmlFor="customer-branding-name">Name on this customer&apos;s reports</Label>
          <div className="flex gap-2">
            <Input id="customer-branding-name" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} placeholder="The customer's name" />
            <Button type="submit" variant="outline" disabled={saveName.isPending}>Save name</Button>
          </div>
          <p className="text-xs text-muted-foreground">Up to 80 characters. Leave it empty and save to print no name.</p>
        </form>
        <div className="space-y-2">
          <Label htmlFor="customer-branding-logo">Logo on this customer&apos;s reports</Label>
          <p className="text-xs text-muted-foreground" data-testid="customer-branding-logo-state">
            {logo ? `On file: ${logo.type === 'image/png' ? 'PNG' : 'JPEG'}, ${logo.width} × ${logo.height} pixels, ${Math.ceil(logo.bytes / 1024)} KB.` : 'No logo on file.'}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <input id="customer-branding-logo" ref={fileRef} type="file" accept="image/png,image/jpeg" className="text-sm" onChange={(e) => chooseFile(e.target.files?.[0] ?? null)} />
            <Button type="button" variant="outline" disabled={!file || tooBig || upload.isPending} onClick={() => upload.mutate()}>Upload logo</Button>
            {file && <Button type="button" variant="ghost" onClick={clearFile}>Clear</Button>}
            {logo && <Button type="button" variant="ghost" disabled={remove.isPending} onClick={() => remove.mutate()}>Remove logo</Button>}
          </div>
          {preview && (
            <div className="space-y-1" data-testid="customer-branding-preview">
              <p className="text-xs text-muted-foreground">Preview of the file you chose (not yet uploaded):</p>
              <img src={preview} alt="Preview of the chosen logo" className="max-h-16 max-w-48 rounded border bg-background object-contain p-1" />
            </div>
          )}
          {tooBig && <p className="text-xs text-status-critical">This file is over 256 KB and would be refused.</p>}
          <p className="text-xs text-muted-foreground">PNG or JPEG, at most 256 KB and 2000 pixels a side, judged by its content. SVG, GIF and WebP are not accepted. The logo is stored by Rem0te and never loaded from a web address.</p>
        </div>
      </CardContent>
    </Card>
  );
}

/**
 * The portal logo is an upload to this server, never a link to another site
 * (0.199.0, sec.csp-image-origins, §193; the owner's decision of 2026-12-14).
 *
 * Until 0.199 Settings → Branding took a logo at any address (the create DTO
 * checked @IsUrl, the update DTO only @IsString), so the console's
 * Content-Security-Policy had to allow images from every https origin. Now
 * the only logo accepted is the path PATCH /platform/:id/branding/logo
 * returns for an uploaded file, and img-src is 'self' data: blob:.
 *
 * A link stored before 0.199 is kept in the database (nothing is deleted) but
 * never handed to a page: readers return null in its place, and the branding
 * pages say it must be uploaded again.
 */
// Every name the upload handler has ever given a file: `<ms>-<32 hex>` since
// 2026-03-13, `<ms>-<base 36>` before it (production's own logo is one).
export const UPLOADED_LOGO_RE = /^\/uploads\/logos\/\d{10,16}-[0-9a-z]{6,64}\.(?:png|jpg|gif|webp)$/;

export const LOGO_UPLOAD_ONLY = 'A logo is uploaded to this server (Settings → Branding → Upload logo). A link to an image on another site is not accepted.';

export function isUploadedLogo(url: unknown): url is string {
  return typeof url === 'string' && UPLOADED_LOGO_RE.test(url);
}

/** The logo a page may show: an uploaded one, or null. */
export function shownLogoUrl(url: string | null | undefined): string | null {
  return isUploadedLogo(url) ? url : null;
}

/** True when a logo is stored that the pages will not show (a pre-0.199 link). */
export function logoNeedsUpload(url: string | null | undefined): boolean {
  return !!url && !isUploadedLogo(url);
}

/** A branding row as the pages receive it: the logo only if it is an upload. */
export function publicBranding<T extends { logoUrl?: string | null }>(b: T | null): (T & { logoNeedsUpload: boolean }) | null {
  if (!b) return null;
  return { ...b, logoUrl: shownLogoUrl(b.logoUrl), logoNeedsUpload: logoNeedsUpload(b.logoUrl) };
}

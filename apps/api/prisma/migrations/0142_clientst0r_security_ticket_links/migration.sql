-- 0.154 (§146): a device's security summary sent to ClientSt0r (cs.security,
-- PROPOSED P17, not agreed by ClientSt0r), and "Open in the PSA" ticket links
-- (ux.p1-12). The rules in words: docs/integration-clientst0r.md and
-- docs/ai-and-tickets.md.

-- ── cs.security ────────────────────────────────────────────────────────────
-- Three audit actions. SECURITY_SHARE_REQUESTED is written with logOrFail
-- before the snapshot leaves; its meta is ids, counts and closed values only.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_SHARE_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_SHARE_FINISHED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_SHARE_REFUSED';

-- ── ux.p1-12 ───────────────────────────────────────────────────────────────
-- The one host a connector's tickets live on. A ticket's URL is a link only
-- when it is https to exactly this host (psa/ticket-link.ts); otherwise text.
-- Null (the default, and every existing row): no ticket is ever a link.
-- Lower-case DNS labels with at least one dot, as TICKET_LINK_HOST_RE.
ALTER TABLE "PsaConnector" ADD COLUMN "ticketLinkHost" TEXT;
ALTER TABLE "PsaConnector" ADD CONSTRAINT "PsaConnector_ticketLinkHost" CHECK (
  "ticketLinkHost" IS NULL OR (
    char_length("ticketLinkHost") BETWEEN 4 AND 253
    AND "ticketLinkHost" ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$'
  )
);

-- 0.186 (§176): R08 step-up session binding and R07 outbound revalidation.
-- The rules in words: docs/SECURITY-AUDIT.md (2026-12-10, R07 and R08).

-- ── R08 ────────────────────────────────────────────────────────────────────
-- An SSO step-up round trip records the session it was started from by its
-- random sid as well as its iat, so the proof minted on the provider's
-- redirect back is bound to that one session. Nullable: rows from before the
-- upgrade (ten-minute lifetime) are refused at the callback, which needs it.
ALTER TABLE "OidcLoginState" ADD COLUMN "sessionSid" TEXT;
ALTER TABLE "OidcLoginState" ADD CONSTRAINT "OidcLoginState_sessionSid_shape"
  CHECK ("sessionSid" IS NULL OR "sessionSid" ~ '^[A-Za-z0-9_-]{16,64}$');

-- ── R07 ────────────────────────────────────────────────────────────────────
-- An outbound integration event the worker will not send: its mapping, its
-- device's customer or its requester changed after it was queued, or the peer
-- refused it as unauthorized (permanent, never retried). Meta is ids and a
-- closed reason only.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'INTEGRATION_EVENT_WITHHELD';

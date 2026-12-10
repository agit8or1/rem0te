-- 0.183 (§173, L5; docs/SECURITY-AUDIT.md, the 2026-12-10 pass).
--
-- The TOTP and recovery-code lockouts move from in-process Maps into the
-- database, as the password lockout did in 0.59 (LoginLockout): a restart no
-- longer forgets five failures, and every API process counts the same ones.
-- One row per account and kind. Written only by MfaService, which counts a
-- failure with one INSERT … ON CONFLICT DO UPDATE (so racing failures each
-- count) and deletes the row on a success.

CREATE TABLE "MfaLockout" (
  "userId"    TEXT NOT NULL,
  "kind"      TEXT NOT NULL,
  "count"     INTEGER NOT NULL DEFAULT 0,
  "until"     TIMESTAMP(3) NOT NULL,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "MfaLockout_pkey" PRIMARY KEY ("userId", "kind"),
  CONSTRAINT "MfaLockout_kind_check" CHECK ("kind" IN ('totp', 'recovery')),
  CONSTRAINT "MfaLockout_count_check" CHECK ("count" >= 0),
  CONSTRAINT "MfaLockout_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX "MfaLockout_updatedAt_idx" ON "MfaLockout"("updatedAt");

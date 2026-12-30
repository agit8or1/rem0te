-- 0.319 (§331, sec.installation-health; docs/installation-health.md):
-- installation health exceptions. One table and three audit actions.
-- Additive: no backfill, no UPDATE, no DELETE of an existing row.
--
-- An exception names one check of installation-health.ts's closed list, for
-- the whole installation ("customerId" NULL) or one business, with a reason
-- (3–300 characters), an accountable owner and an expiry no more than 365
-- days after it was granted. It is ended (revoked or expired), never edited
-- or deleted, so the history stays. The checks that are only read for the
-- whole installation can never carry a business. One open exception per
-- check and scope.
CREATE TABLE "InstallationHealthException" (
    "id" TEXT NOT NULL,
    "customerId" TEXT,
    "checkId" TEXT NOT NULL,
    "reason" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "endedAt" TIMESTAMP(3),
    "endedById" TEXT,
    "endCause" TEXT,
    CONSTRAINT "InstallationHealthException_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "InstallationHealthException_checkId_check" CHECK ("checkId" IN (
        'identity.mfa_coverage', 'access.privileged_accounts', 'access.standing_technician_grants', 'access.delegated_admin', 'apikeys.hygiene',
        'keys.rotation_record', 'keys.session_recording', 'config.database_tls', 'software.installed_version', 'backup.database')),
    CONSTRAINT "InstallationHealthException_scope_check" CHECK ("customerId" IS NULL OR "checkId" IN (
        'identity.mfa_coverage', 'access.privileged_accounts', 'access.standing_technician_grants', 'access.delegated_admin', 'apikeys.hygiene')),
    CONSTRAINT "InstallationHealthException_reason_check" CHECK (length("reason") BETWEEN 3 AND 300),
    CONSTRAINT "InstallationHealthException_expiry_check" CHECK ("expiresAt" > "createdAt" AND "expiresAt" <= "createdAt" + INTERVAL '365 days'),
    CONSTRAINT "InstallationHealthException_end_check" CHECK (("endedAt" IS NULL AND "endCause" IS NULL AND "endedById" IS NULL) OR ("endedAt" IS NOT NULL AND "endCause" IN ('revoked', 'expired')))
);
CREATE INDEX "InstallationHealthException_customerId_checkId_idx" ON "InstallationHealthException"("customerId", "checkId");
CREATE UNIQUE INDEX "InstallationHealthException_open_key" ON "InstallationHealthException"(COALESCE("customerId", ''), "checkId") WHERE "endedAt" IS NULL;
ALTER TABLE "InstallationHealthException" ADD CONSTRAINT "InstallationHealthException_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- An exception is never edited: only its end may be written, once.
CREATE FUNCTION installation_health_exception_end_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD."endedAt" IS NOT NULL
     OR NEW."id" IS DISTINCT FROM OLD."id" OR NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."checkId" IS DISTINCT FROM OLD."checkId"
     OR NEW."reason" IS DISTINCT FROM OLD."reason" OR NEW."ownerId" IS DISTINCT FROM OLD."ownerId" OR NEW."expiresAt" IS DISTINCT FROM OLD."expiresAt"
     OR NEW."createdById" IS DISTINCT FROM OLD."createdById" OR NEW."createdAt" IS DISTINCT FROM OLD."createdAt" THEN
    RAISE EXCEPTION 'an installation health exception is never edited; only its end is written, once';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER installation_health_exception_end_only BEFORE UPDATE ON "InstallationHealthException"
  FOR EACH ROW EXECUTE FUNCTION installation_health_exception_end_only();

ALTER TYPE "ActivityAction" ADD VALUE 'INSTALLATION_HEALTH_VIEWED';
ALTER TYPE "ActivityAction" ADD VALUE 'INSTALLATION_HEALTH_EXCEPTION_GRANTED';
ALTER TYPE "ActivityAction" ADD VALUE 'INSTALLATION_HEALTH_EXCEPTION_ENDED';

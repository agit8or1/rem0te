-- 0.162 (§153): the remote access policy and durable rotation evidence
-- (rd.password-fallback-policy, rd.rotation-evidence). The rules in words:
-- docs/connecting.md "Remote access policy" and docs/offboarding.md.
--
-- Owner decision of 2026-12-09: prefer verified one-time access (Managed
-- Secure Access, managed and verified). The permanent RustDesk password is a
-- fallback, handed out only where a policy explicitly allows it. No policy
-- that applies means off. So that nothing stops working, this migration
-- writes `allowed` for every business that exists now. A business created
-- later starts with no policy (off) unless a Platform Admin sets a global one.

-- Three audit actions. Their meta carries ids, scopes and closed values.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'REMOTE_ACCESS_POLICY_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'CREDENTIALS_BULK_ROTATION_REQUESTED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'ENDPOINT_PASSWORD_FALLBACK_REFUSED';

-- Durable rotation evidence (remote-access/rotation-evidence.ts). Until 0.162
-- the last acknowledgement existed only as a best-effort audit row, and the
-- time a password was handed out nowhere.
ALTER TABLE "RustdeskNode" ADD COLUMN "passwordDisclosedAt" TIMESTAMP(3);
ALTER TABLE "RustdeskNode" ADD COLUMN "rotationRequestedAt" TIMESTAMP(3);
ALTER TABLE "RustdeskNode" ADD COLUMN "rotationDeliveredAt" TIMESTAMP(3);
ALTER TABLE "RustdeskNode" ADD COLUMN "rotationAckAt" TIMESTAMP(3);

-- A rotation staged before 0.162 was requested when it was staged.
UPDATE "RustdeskNode" SET "rotationRequestedAt" = "pendingPasswordAt" WHERE "pendingPasswordAt" IS NOT NULL;

-- CreateTable
CREATE TABLE "RemoteAccessPolicy" (
    "id" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT,
    "siteId" TEXT,
    "passwordFallback" TEXT NOT NULL,
    "updatedById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "RemoteAccessPolicy_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "RemoteAccessPolicy_siteId_key" ON "RemoteAccessPolicy"("siteId");

-- CreateIndex
CREATE INDEX "RemoteAccessPolicy_customerId_idx" ON "RemoteAccessPolicy"("customerId");

-- AddForeignKey
ALTER TABLE "RemoteAccessPolicy" ADD CONSTRAINT "RemoteAccessPolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RemoteAccessPolicy" ADD CONSTRAINT "RemoteAccessPolicy_siteId_fkey" FOREIGN KEY ("siteId") REFERENCES "Site"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- The closed lists, in remote-access/fallback.ts's order.
ALTER TABLE "RemoteAccessPolicy" ADD CONSTRAINT "RemoteAccessPolicy_scope"
  CHECK ("scope" IN ('global', 'business', 'site'));
ALTER TABLE "RemoteAccessPolicy" ADD CONSTRAINT "RemoteAccessPolicy_passwordFallback"
  CHECK ("passwordFallback" IN ('allowed', 'off'));
-- Each scope names exactly its own target.
ALTER TABLE "RemoteAccessPolicy" ADD CONSTRAINT "RemoteAccessPolicy_target" CHECK (
  ("scope" = 'global' AND "customerId" IS NULL AND "siteId" IS NULL)
  OR ("scope" = 'business' AND "customerId" IS NOT NULL AND "siteId" IS NULL)
  OR ("scope" = 'site' AND "customerId" IS NOT NULL AND "siteId" IS NOT NULL)
);
-- One policy per scope: one global, one per business (a site's is unique by siteId).
CREATE UNIQUE INDEX "RemoteAccessPolicy_one_global" ON "RemoteAccessPolicy" ("scope") WHERE "scope" = 'global';
CREATE UNIQUE INDEX "RemoteAccessPolicy_one_business" ON "RemoteAccessPolicy" ("customerId") WHERE "scope" = 'business';

-- A site's policy belongs to the site's own business.
CREATE OR REPLACE FUNCTION remote_access_policy_site_business() RETURNS trigger AS $$
BEGIN
  IF NEW."siteId" IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM "Site" s WHERE s."id" = NEW."siteId" AND s."customerId" = NEW."customerId"
  ) THEN
    RAISE EXCEPTION 'RemoteAccessPolicy: the site is not in this business';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
CREATE TRIGGER "RemoteAccessPolicy_site_business_trg"
  BEFORE INSERT OR UPDATE ON "RemoteAccessPolicy"
  FOR EACH ROW EXECUTE FUNCTION remote_access_policy_site_business();

-- Nothing stops working: every business that exists now allows the fallback,
-- as it did before this release. Changing it is the business's choice.
INSERT INTO "RemoteAccessPolicy" ("id", "scope", "tenantId", "customerId", "siteId", "passwordFallback", "updatedById", "createdAt", "updatedAt")
SELECT 'rap0147' || md5(c."id"), 'business', c."tenantId", c."id", NULL, 'allowed', NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM "Customer" c;

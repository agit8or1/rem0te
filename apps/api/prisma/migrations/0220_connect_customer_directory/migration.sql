-- 0.273 (§276, K3): Agit8or Connect customer-directory/1, both directions.
-- Additive: customer links (the SDK's link key, unique; a business linked at
-- most once per connection), the explicit export selection of a connection
-- (empty by default), scheduled-preview settings and the mapping history.
-- One audit action. No backfill, no UPDATE, no DELETE of existing rows.
--
-- Enforced here, not only in code:
--   - every row's connection belongs to the row's operator tenant, and a
--     link's or offer's business too (the 0219 tenant functions);
--   - a link is unique per (operator, connection, peer installation, remote
--     id) and per SDK link key, and a business is linked once per connection,
--     so a retried or concurrent import can never create a second link;
--   - a tenant grant can be ACTIVE only for a business linked to the very
--     remote id it names on that connection: an import never grants, and no
--     grant exists without the link the administrator made (revoking a grant,
--     or revocation of its connection, never needs one);
--   - an offered business is never one the peer names (a link with peer
--     authority on that connection): one name authority per link, no loop.
-- No company name is stored here except a link's last synchronized name, which
-- is the SDK's last_label; the history keeps counts and digests only.

ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_DIRECTORY';

-- CreateTable
CREATE TABLE "ConnectCustomerLink" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "peerInstallation" TEXT NOT NULL,
    "remoteId" TEXT NOT NULL,
    "linkKey" CHAR(64) NOT NULL,
    "lastLabel" TEXT NOT NULL,
    "authority" TEXT NOT NULL DEFAULT 'peer',
    "authorityById" TEXT,
    "authorityAt" TIMESTAMP(3),
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSyncedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectCustomerLink_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ConnectCustomerLink_authority_check" CHECK ("authority" IN ('peer', 'local')),
    CONSTRAINT "ConnectCustomerLink_remoteId_check" CHECK (char_length("remoteId") BETWEEN 1 AND 128),
    CONSTRAINT "ConnectCustomerLink_lastLabel_check" CHECK (char_length("lastLabel") BETWEEN 1 AND 200),
    CONSTRAINT "ConnectCustomerLink_linkKey_check" CHECK ("linkKey" ~ '^[0-9a-f]{64}$')
);

-- CreateTable
CREATE TABLE "ConnectDirectoryOffer" (
    "connectionId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectDirectoryOffer_pkey" PRIMARY KEY ("connectionId","customerId")
);

-- CreateTable
CREATE TABLE "ConnectDirectorySettings" (
    "connectionId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "previewEveryHours" INTEGER NOT NULL DEFAULT 0,
    "nextPreviewAt" TIMESTAMP(3),
    "lastPreviewAt" TIMESTAMP(3),
    "lastPreview" JSONB,
    "lastErrorCode" TEXT,
    "updatedById" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectDirectorySettings_pkey" PRIMARY KEY ("connectionId"),
    CONSTRAINT "ConnectDirectorySettings_every_check" CHECK ("previewEveryHours" IN (0, 6, 12, 24, 168))
);

-- CreateTable
CREATE TABLE "ConnectDirectoryRun" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "actorId" TEXT,
    "status" TEXT NOT NULL,
    "counts" JSONB NOT NULL DEFAULT '{}',
    "planDigest" CHAR(64),
    "expiresAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectDirectoryRun_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ConnectDirectoryRun_kind_check" CHECK ("kind" IN ('preview', 'scheduled', 'apply', 'resolve', 'offer', 'unlink', 'authority', 'grant', 'grant_revoked', 'permissions', 'settings')),
    CONSTRAINT "ConnectDirectoryRun_status_check" CHECK ("status" IN ('open', 'used', 'ok', 'failed'))
);

-- CreateIndex
CREATE UNIQUE INDEX "ConnectCustomerLink_linkKey_key" ON "ConnectCustomerLink"("linkKey");
CREATE UNIQUE INDEX "ConnectCustomerLink_tenantId_connectionId_peerInstallation_remoteId_key" ON "ConnectCustomerLink"("tenantId", "connectionId", "peerInstallation", "remoteId");
CREATE UNIQUE INDEX "ConnectCustomerLink_connectionId_customerId_key" ON "ConnectCustomerLink"("connectionId", "customerId");
CREATE INDEX "ConnectCustomerLink_tenantId_customerId_idx" ON "ConnectCustomerLink"("tenantId", "customerId");
CREATE INDEX "ConnectDirectoryOffer_tenantId_idx" ON "ConnectDirectoryOffer"("tenantId");
CREATE INDEX "ConnectDirectoryRun_tenantId_connectionId_createdAt_idx" ON "ConnectDirectoryRun"("tenantId", "connectionId", "createdAt");

-- AddForeignKey
ALTER TABLE "ConnectCustomerLink" ADD CONSTRAINT "ConnectCustomerLink_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectCustomerLink" ADD CONSTRAINT "ConnectCustomerLink_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectDirectoryOffer" ADD CONSTRAINT "ConnectDirectoryOffer_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectDirectoryOffer" ADD CONSTRAINT "ConnectDirectoryOffer_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectDirectorySettings" ADD CONSTRAINT "ConnectDirectorySettings_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectDirectoryRun" ADD CONSTRAINT "ConnectDirectoryRun_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ── tenant ownership (the 0219 functions) ───────────────────────────────────
CREATE TRIGGER connect_customer_link_tenant BEFORE INSERT OR UPDATE ON "ConnectCustomerLink" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_customer_link_customer BEFORE INSERT OR UPDATE ON "ConnectCustomerLink" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();
CREATE TRIGGER connect_directory_offer_tenant BEFORE INSERT OR UPDATE ON "ConnectDirectoryOffer" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_directory_offer_customer BEFORE INSERT OR UPDATE ON "ConnectDirectoryOffer" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();
CREATE TRIGGER connect_directory_settings_tenant BEFORE INSERT OR UPDATE ON "ConnectDirectorySettings" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_directory_run_tenant BEFORE INSERT OR UPDATE ON "ConnectDirectoryRun" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();

-- ── a link's identity never changes: unlink and link again ──────────────────
CREATE FUNCTION connect_customer_link_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."tenantId" <> OLD."tenantId" OR NEW."connectionId" <> OLD."connectionId" OR NEW."customerId" <> OLD."customerId"
     OR NEW."peerInstallation" <> OLD."peerInstallation" OR NEW."remoteId" <> OLD."remoteId" OR NEW."linkKey" <> OLD."linkKey" THEN
    RAISE EXCEPTION 'a customer link''s identity never changes' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_customer_link_identity BEFORE UPDATE ON "ConnectCustomerLink" FOR EACH ROW EXECUTE FUNCTION connect_customer_link_identity();

-- ── an active tenant grant needs the administrator's link ───────────────────
CREATE FUNCTION connect_tenant_grant_linked() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."status" = 'active' AND NOT EXISTS (
    SELECT 1 FROM "ConnectCustomerLink" WHERE "connectionId" = NEW."connectionId" AND "customerId" = NEW."customerId"
      AND "remoteId" = NEW."remoteTenant" AND "tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'an active tenant grant needs a customer link for the same connection, business and remote id' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_tenant_grant_linked BEFORE INSERT OR UPDATE ON "ConnectTenantGrant" FOR EACH ROW EXECUTE FUNCTION connect_tenant_grant_linked();

-- ── an offer is never a business the peer names on that connection ─────────
CREATE FUNCTION connect_directory_offer_authority() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM "ConnectCustomerLink" WHERE "connectionId" = NEW."connectionId" AND "customerId" = NEW."customerId" AND "authority" = 'peer') THEN
    RAISE EXCEPTION 'the other installation names this business on this connection; it is not offered back' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_directory_offer_authority BEFORE INSERT OR UPDATE ON "ConnectDirectoryOffer" FOR EACH ROW EXECUTE FUNCTION connect_directory_offer_authority();
-- and the other way round: a link the peer names is never left offered back to it
CREATE FUNCTION connect_customer_link_no_offer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."authority" = 'peer' AND EXISTS (SELECT 1 FROM "ConnectDirectoryOffer" WHERE "connectionId" = NEW."connectionId" AND "customerId" = NEW."customerId") THEN
    RAISE EXCEPTION 'a business offered to this installation cannot take its name from it; withdraw the offer in the same change' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_customer_link_no_offer BEFORE INSERT OR UPDATE ON "ConnectCustomerLink" FOR EACH ROW EXECUTE FUNCTION connect_customer_link_no_offer();

-- 0.287 (§294, R11): Agit8or Connect completion items that are local.
-- Additive: no backfill, no UPDATE of existing rows, no DELETE.
--
--   - ConnectKillSwitch: one row per operator tenant; engaged stops every
--     Connect send and receive of that tenant's connections, deleting nothing.
--   - ConnectConnection: autoRotate (scheduled 90-day key rotation through the
--     existing rotation path, on by default), rotationRemindedAt and
--     rotationAttemptAt (one reminder per cycle, one automatic attempt a day).
--   - ConnectSyncConflict: a customer-directory/1 field both sides changed,
--     recorded for a person to choose keep_local or take_remote; never resolved
--     by itself. The only field the contract carries is the name.
--   - ConnectAssetLink: endpoint <-> the hub's asset id (ready for K5, unused
--     until then). A row needs a strong identifier in its basis (never a
--     hostname, address or MAC alone), and a confirmed row a person.
-- Two audit actions.

ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_KILL_SWITCH';
ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_ASSET_LINK';

-- ── the kill switch ────────────────────────────────────────────────────────
CREATE TABLE "ConnectKillSwitch" (
    "tenantId" TEXT NOT NULL,
    "engaged" BOOLEAN NOT NULL DEFAULT false,
    "reason" TEXT,
    "engagedAt" TIMESTAMP(3),
    "engagedById" TEXT,
    "releasedAt" TIMESTAMP(3),
    "releasedById" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectKillSwitch_pkey" PRIMARY KEY ("tenantId"),
    CONSTRAINT "ConnectKillSwitch_reason_check" CHECK ("reason" IS NULL OR char_length("reason") <= 200),
    -- Engaged only by a person, and with the time it was engaged.
    CONSTRAINT "ConnectKillSwitch_engaged_check" CHECK (NOT "engaged" OR ("engagedAt" IS NOT NULL AND "engagedById" IS NOT NULL))
);
ALTER TABLE "ConnectKillSwitch" ADD CONSTRAINT "ConnectKillSwitch_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ── scheduled rotation ─────────────────────────────────────────────────────
ALTER TABLE "ConnectConnection" ADD COLUMN "autoRotate" BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE "ConnectConnection" ADD COLUMN "rotationRemindedAt" TIMESTAMP(3);
ALTER TABLE "ConnectConnection" ADD COLUMN "rotationAttemptAt" TIMESTAMP(3);

-- ── conflicts ──────────────────────────────────────────────────────────────
CREATE TABLE "ConnectSyncConflict" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "linkId" TEXT,
    "profile" TEXT NOT NULL,
    "field" TEXT NOT NULL,
    "remoteId" TEXT NOT NULL,
    "baseValue" TEXT,
    "localValue" TEXT,
    "remoteValue" TEXT,
    "review" CHAR(64) NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'open',
    "resolution" TEXT,
    "detectedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "resolvedAt" TIMESTAMP(3),
    "resolvedById" TEXT,

    CONSTRAINT "ConnectSyncConflict_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ConnectSyncConflict_profile_check" CHECK ("profile" = 'customer-directory/1'),
    -- The fields a conflict can be about: what customer-directory/1 carries. Never a credential.
    CONSTRAINT "ConnectSyncConflict_field_check" CHECK ("field" IN ('name')),
    CONSTRAINT "ConnectSyncConflict_status_check" CHECK ("status" IN ('open', 'resolved', 'superseded', 'cleared')),
    CONSTRAINT "ConnectSyncConflict_resolution_check" CHECK ("resolution" IS NULL OR "resolution" IN ('keep_local', 'take_remote')),
    -- Resolved only by a person choosing a side; nothing else carries a resolution.
    CONSTRAINT "ConnectSyncConflict_resolved_check" CHECK (("status" = 'resolved') = ("resolution" IS NOT NULL AND "resolvedById" IS NOT NULL AND "resolvedAt" IS NOT NULL)),
    CONSTRAINT "ConnectSyncConflict_values_check" CHECK (coalesce(char_length("baseValue"), 0) <= 200 AND coalesce(char_length("localValue"), 0) <= 200 AND coalesce(char_length("remoteValue"), 0) <= 200),
    CONSTRAINT "ConnectSyncConflict_review_check" CHECK ("review" ~ '^[0-9a-f]{64}$')
);
CREATE UNIQUE INDEX "ConnectSyncConflict_open_key" ON "ConnectSyncConflict"("connectionId", "remoteId", "field") WHERE "status" = 'open';
CREATE INDEX "ConnectSyncConflict_tenantId_connectionId_status_idx" ON "ConnectSyncConflict"("tenantId", "connectionId", "status");
ALTER TABLE "ConnectSyncConflict" ADD CONSTRAINT "ConnectSyncConflict_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectSyncConflict" ADD CONSTRAINT "ConnectSyncConflict_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectSyncConflict" ADD CONSTRAINT "ConnectSyncConflict_linkId_fkey" FOREIGN KEY ("linkId") REFERENCES "ConnectCustomerLink"("id") ON DELETE SET NULL ON UPDATE CASCADE;
CREATE TRIGGER connect_sync_conflict_tenant BEFORE INSERT OR UPDATE ON "ConnectSyncConflict" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_sync_conflict_customer BEFORE INSERT OR UPDATE ON "ConnectSyncConflict" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();

-- ── asset links (K5 groundwork) ────────────────────────────────────────────
CREATE TABLE "ConnectAssetLink" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "peerInstallation" TEXT NOT NULL,
    "remoteAssetId" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'suggested',
    "basis" TEXT[] NOT NULL,
    "suggestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "decidedAt" TIMESTAMP(3),
    "decidedById" TEXT,

    CONSTRAINT "ConnectAssetLink_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ConnectAssetLink_status_check" CHECK ("status" IN ('suggested', 'confirmed', 'dismissed', 'unlinked')),
    CONSTRAINT "ConnectAssetLink_remoteAssetId_check" CHECK (char_length("remoteAssetId") BETWEEN 1 AND 128),
    -- Only these words; and at least one strong identifier: never a hostname, address or MAC alone.
    CONSTRAINT "ConnectAssetLink_basis_known_check" CHECK ("basis" <@ ARRAY['serial', 'endpoint_ref', 'management_id', 'hostname', 'ip', 'mac']::TEXT[]),
    CONSTRAINT "ConnectAssetLink_basis_strong_check" CHECK ("basis" && ARRAY['serial', 'endpoint_ref', 'management_id']::TEXT[]),
    -- Every state but a suggestion was decided by a person.
    CONSTRAINT "ConnectAssetLink_decided_check" CHECK ("status" = 'suggested' OR ("decidedById" IS NOT NULL AND "decidedAt" IS NOT NULL))
);
CREATE UNIQUE INDEX "ConnectAssetLink_connectionId_endpointId_remoteAssetId_key" ON "ConnectAssetLink"("connectionId", "endpointId", "remoteAssetId");
CREATE UNIQUE INDEX "ConnectAssetLink_confirmed_endpoint_key" ON "ConnectAssetLink"("connectionId", "endpointId") WHERE "status" = 'confirmed';
CREATE UNIQUE INDEX "ConnectAssetLink_confirmed_asset_key" ON "ConnectAssetLink"("connectionId", "peerInstallation", "remoteAssetId") WHERE "status" = 'confirmed';
CREATE INDEX "ConnectAssetLink_tenantId_connectionId_status_idx" ON "ConnectAssetLink"("tenantId", "connectionId", "status");
CREATE INDEX "ConnectAssetLink_endpointId_idx" ON "ConnectAssetLink"("endpointId");
ALTER TABLE "ConnectAssetLink" ADD CONSTRAINT "ConnectAssetLink_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectAssetLink" ADD CONSTRAINT "ConnectAssetLink_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectAssetLink" ADD CONSTRAINT "ConnectAssetLink_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;
CREATE TRIGGER connect_asset_link_tenant BEFORE INSERT OR UPDATE ON "ConnectAssetLink" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_asset_link_customer BEFORE INSERT OR UPDATE ON "ConnectAssetLink" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();

-- The computer is the row's business's, and a suggestion or a link exists only for a business linked on that
-- connection (the administrator's customer link): an asset is never matched outside the mapped business.
CREATE FUNCTION connect_asset_link_scope() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Endpoint" WHERE "id" = NEW."endpointId" AND "customerId" = NEW."customerId") THEN
    RAISE EXCEPTION 'an asset link names a computer of another business' USING ERRCODE = '23514';
  END IF;
  IF NEW."status" IN ('suggested', 'confirmed') AND NOT EXISTS (
    SELECT 1 FROM "ConnectCustomerLink" WHERE "connectionId" = NEW."connectionId" AND "customerId" = NEW."customerId" AND "peerInstallation" = NEW."peerInstallation"
  ) THEN
    RAISE EXCEPTION 'an asset link needs its business linked on that connection' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_asset_link_scope BEFORE INSERT OR UPDATE ON "ConnectAssetLink" FOR EACH ROW EXECUTE FUNCTION connect_asset_link_scope();

-- A row's identity never changes: a different computer or asset is a different row.
CREATE FUNCTION connect_asset_link_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."tenantId" <> OLD."tenantId" OR NEW."connectionId" <> OLD."connectionId" OR NEW."customerId" <> OLD."customerId"
     OR NEW."endpointId" <> OLD."endpointId" OR NEW."peerInstallation" <> OLD."peerInstallation" OR NEW."remoteAssetId" <> OLD."remoteAssetId" THEN
    RAISE EXCEPTION 'an asset link''s identity never changes' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_asset_link_identity BEFORE UPDATE ON "ConnectAssetLink" FOR EACH ROW EXECUTE FUNCTION connect_asset_link_identity();

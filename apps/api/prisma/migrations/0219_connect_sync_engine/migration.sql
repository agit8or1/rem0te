-- 0.272 (§275, K2): the Agit8or Connect sync engine. Additive: the SDK's
-- sync tables (integration/sync.sql at agit8or-connect 34da998, translated
-- to PostgreSQL column for column), the SDK's PostgreSQL event queue and
-- rate-limit tables (stores.ts SCHEMA, the statements PostgresEventQueue and
-- PostgresRateLimitStore run), and rem0te's own per-connection sync state,
-- tenant grants, source revisions and review list. One audit action. No
-- backfill, no UPDATE, no DELETE; nothing here is used while
-- AGIT8OR_CONNECT is not 'on', and with no sync profile registered (K2 ships
-- none) nothing is ever enqueued or applied.
--
-- Tenant ownership is in every row and enforced here, not only in code:
--   - connect_event_queue.owner_tenant is set by a trigger from the
--     connection the row names (a caller cannot choose it), and a queued
--     event's id, connection, owner, tenant, type and body never change;
--   - connect_sync_receipt and connect_sync_cursor rows are inserted by the
--     SDK's applySync, which knows no owner; the host fills owner_tenant and
--     connection_id in the same transaction, and a deferred constraint
--     trigger refuses the COMMIT of any row whose owner is missing or is not
--     its connection's tenant;
--   - a tenant grant's connection and customer must both belong to the
--     grant's operator tenant.
-- No table stores a key, a token or an event body in clear: a queued body is
-- the a8cq1 AES-256-GCM envelope sealed under CONNECT_MASTER_KEY, and the
-- receipts, cursors and review list keep digests only.

ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_SYNC';

-- ── integration/sync.sql (agit8or-connect 34da998), PostgreSQL ──────────────
CREATE TABLE connect_sync_receipt (
    event_key CHAR(64) PRIMARY KEY,
    subject_key CHAR(64) NOT NULL,
    payload_hash CHAR(64) NOT NULL,
    outcome VARCHAR(16) NOT NULL,
    received_at BIGINT NOT NULL,
    -- host columns (rem0te): written in applySync's transaction, checked at COMMIT
    owner_tenant TEXT,
    connection_id TEXT
);
CREATE TABLE connect_sync_cursor (
    subject_key CHAR(64) PRIMARY KEY,
    revision BIGINT NOT NULL,
    payload_hash CHAR(64) NOT NULL,
    -- host columns (rem0te): written in applySync's transaction, checked at COMMIT
    owner_tenant TEXT,
    connection_id TEXT
);
CREATE INDEX connect_sync_receipt_received ON connect_sync_receipt (received_at);
CREATE INDEX connect_sync_receipt_connection ON connect_sync_receipt (connection_id);
CREATE INDEX connect_sync_cursor_connection ON connect_sync_cursor (connection_id);
ALTER TABLE connect_sync_receipt ADD CONSTRAINT connect_sync_receipt_connection_fkey FOREIGN KEY (connection_id) REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE connect_sync_cursor ADD CONSTRAINT connect_sync_cursor_connection_fkey FOREIGN KEY (connection_id) REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE connect_sync_receipt ADD CONSTRAINT connect_sync_receipt_outcome_check CHECK (outcome IN ('pending', 'applied', 'stale', 'unchanged', 'conflict'));

CREATE FUNCTION connect_sync_receipt_owned() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE o TEXT; c TEXT;
BEGIN
  SELECT owner_tenant, connection_id INTO o, c FROM connect_sync_receipt WHERE event_key = NEW.event_key;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF o IS NULL OR c IS NULL OR NOT EXISTS (SELECT 1 FROM "ConnectConnection" WHERE "id" = c AND "tenantId" = o) THEN
    RAISE EXCEPTION 'connect_sync_receipt row without its owning connection' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER connect_sync_receipt_owned AFTER INSERT OR UPDATE ON connect_sync_receipt
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION connect_sync_receipt_owned();

CREATE FUNCTION connect_sync_cursor_owned() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE o TEXT; c TEXT;
BEGIN
  SELECT owner_tenant, connection_id INTO o, c FROM connect_sync_cursor WHERE subject_key = NEW.subject_key;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF o IS NULL OR c IS NULL OR NOT EXISTS (SELECT 1 FROM "ConnectConnection" WHERE "id" = c AND "tenantId" = o) THEN
    RAISE EXCEPTION 'connect_sync_cursor row without its owning connection' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER connect_sync_cursor_owned AFTER INSERT OR UPDATE ON connect_sync_cursor
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION connect_sync_cursor_owned();

-- ── the SDK's PostgreSQL event queue and rate limits (stores.ts SCHEMA) ──────
CREATE TABLE connect_event_queue (
    event_id TEXT PRIMARY KEY, connection_id TEXT NOT NULL, seq BIGINT NOT NULL, event_type TEXT NOT NULL,
    tenant TEXT NOT NULL, body TEXT NOT NULL, created_at BIGINT NOT NULL, status TEXT NOT NULL,
    attempts BIGINT NOT NULL, reached_attempts BIGINT NOT NULL, next_attempt_at BIGINT NOT NULL,
    lease_owner TEXT, lease_until BIGINT, last_error TEXT, delivered_at BIGINT, requeued_from TEXT,
    -- host column (rem0te): set by connect_event_queue_owner from the connection, never by a caller
    owner_tenant TEXT NOT NULL
);
CREATE INDEX connect_event_queue_due ON connect_event_queue (connection_id, status, seq);
CREATE INDEX connect_event_queue_owner ON connect_event_queue (owner_tenant, connection_id, status);
CREATE TABLE connect_event_seq (connection_id TEXT PRIMARY KEY, seq BIGINT NOT NULL);
CREATE TABLE connect_ratelimit (bucket TEXT NOT NULL, window_start BIGINT NOT NULL, count BIGINT NOT NULL, expires_at BIGINT NOT NULL, PRIMARY KEY (bucket, window_start));
CREATE INDEX connect_ratelimit_expiry ON connect_ratelimit (expires_at);
ALTER TABLE connect_event_queue ADD CONSTRAINT connect_event_queue_connection_fkey FOREIGN KEY (connection_id) REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE connect_event_seq ADD CONSTRAINT connect_event_seq_connection_fkey FOREIGN KEY (connection_id) REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE connect_event_queue ADD CONSTRAINT connect_event_queue_status_check CHECK (status IN ('pending', 'delivered', 'dead', 'cancelled'));
-- A queued body is only ever the sealed envelope (ConnectSyncOutbox.seal): never an event in clear.
ALTER TABLE connect_event_queue ADD CONSTRAINT connect_event_queue_sealed_check CHECK (body LIKE 'a8cq1.%');

CREATE FUNCTION connect_event_queue_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT "tenantId" INTO NEW.owner_tenant FROM "ConnectConnection" WHERE "id" = NEW.connection_id;
    IF NOT FOUND OR NEW.owner_tenant IS NULL THEN
      RAISE EXCEPTION 'connect_event_queue row for an unknown connection' USING ERRCODE = '23503';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.event_id <> OLD.event_id OR NEW.connection_id <> OLD.connection_id OR NEW.owner_tenant <> OLD.owner_tenant
     OR NEW.tenant <> OLD.tenant OR NEW.event_type <> OLD.event_type OR NEW.body <> OLD.body OR NEW.seq <> OLD.seq THEN
    RAISE EXCEPTION 'a queued event keeps its id, connection, owner, tenant, type and body' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_event_queue_owner BEFORE INSERT OR UPDATE ON connect_event_queue
  FOR EACH ROW EXECUTE FUNCTION connect_event_queue_owner();

-- ── rem0te: tenant grants (the binding's source), per-connection state, revisions, review list ──

-- CreateTable
CREATE TABLE "ConnectTenantGrant" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "localRef" TEXT NOT NULL,
    "remoteTenant" TEXT NOT NULL,
    "inboundEvents" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "outboundEvents" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "status" TEXT NOT NULL DEFAULT 'active',
    "syncedRevision" BIGINT NOT NULL DEFAULT 0,
    "createdById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "ConnectTenantGrant_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectSyncState" (
    "connectionId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "circuit" TEXT NOT NULL DEFAULT 'closed',
    "step" INTEGER NOT NULL DEFAULT 0,
    "nextProbeAt" TIMESTAMP(3),
    "consecutiveFailures" INTEGER NOT NULL DEFAULT 0,
    "lastDeliveryAt" TIMESTAMP(3),
    "lastReceiptAt" TIMESTAMP(3),
    "lastSyncAt" TIMESTAMP(3),
    "lastReconcileAt" TIMESTAMP(3),
    "nextHealthAt" TIMESTAMP(3),
    "nextInventoryAt" TIMESTAMP(3),
    "nextReconcileAt" TIMESTAMP(3),
    "syncRequestedAt" TIMESTAMP(3),
    "overflowAt" TIMESTAMP(3),
    "overflowCount" INTEGER NOT NULL DEFAULT 0,
    "lastErrorCode" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectSyncState_pkey" PRIMARY KEY ("connectionId")
);

-- CreateTable
CREATE TABLE "ConnectSyncSource" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "profile" TEXT NOT NULL,
    "schema" TEXT NOT NULL,
    "objectId" TEXT NOT NULL,
    "revision" BIGINT NOT NULL,
    "payloadHash" CHAR(64) NOT NULL,
    "lastType" TEXT NOT NULL,
    "customerRev" BIGINT NOT NULL,
    "originConnectionId" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectSyncSource_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectSyncCustomerRevision" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "revision" BIGINT NOT NULL DEFAULT 0,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectSyncCustomerRevision_pkey" PRIMARY KEY ("customerId")
);

-- CreateTable
CREATE TABLE "ConnectSyncIssue" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "profile" TEXT,
    "eventType" TEXT NOT NULL,
    "eventKey" CHAR(64),
    "subjectKey" CHAR(64),
    "revision" BIGINT,
    "localHash" CHAR(64),
    "incomingHash" CHAR(64),
    "errorCode" TEXT,
    "status" TEXT NOT NULL DEFAULT 'open',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "reviewedAt" TIMESTAMP(3),
    "reviewedById" TEXT,

    CONSTRAINT "ConnectSyncIssue_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ConnectTenantGrant_connectionId_remoteTenant_key" ON "ConnectTenantGrant"("connectionId", "remoteTenant");
CREATE UNIQUE INDEX "ConnectTenantGrant_connectionId_customerId_key" ON "ConnectTenantGrant"("connectionId", "customerId");
CREATE UNIQUE INDEX "ConnectTenantGrant_connectionId_localRef_key" ON "ConnectTenantGrant"("connectionId", "localRef");
CREATE INDEX "ConnectTenantGrant_tenantId_customerId_idx" ON "ConnectTenantGrant"("tenantId", "customerId");
CREATE INDEX "ConnectSyncState_tenantId_idx" ON "ConnectSyncState"("tenantId");
CREATE UNIQUE INDEX "ConnectSyncSource_tenantId_profile_schema_objectId_key" ON "ConnectSyncSource"("tenantId", "profile", "schema", "objectId");
CREATE INDEX "ConnectSyncSource_tenantId_customerId_customerRev_idx" ON "ConnectSyncSource"("tenantId", "customerId", "customerRev");
CREATE INDEX "ConnectSyncCustomerRevision_tenantId_idx" ON "ConnectSyncCustomerRevision"("tenantId");
CREATE INDEX "ConnectSyncIssue_tenantId_connectionId_status_idx" ON "ConnectSyncIssue"("tenantId", "connectionId", "status");

-- AddForeignKey
ALTER TABLE "ConnectTenantGrant" ADD CONSTRAINT "ConnectTenantGrant_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectTenantGrant" ADD CONSTRAINT "ConnectTenantGrant_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectSyncState" ADD CONSTRAINT "ConnectSyncState_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectSyncSource" ADD CONSTRAINT "ConnectSyncSource_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectSyncCustomerRevision" ADD CONSTRAINT "ConnectSyncCustomerRevision_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ConnectSyncIssue" ADD CONSTRAINT "ConnectSyncIssue_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- The states and kinds the code knows; anything else is refused by the database too.
ALTER TABLE "ConnectTenantGrant" ADD CONSTRAINT "ConnectTenantGrant_status_check" CHECK ("status" IN ('active', 'revoked'));
ALTER TABLE "ConnectSyncState" ADD CONSTRAINT "ConnectSyncState_circuit_check" CHECK ("circuit" IN ('closed', 'open', 'half_open'));
ALTER TABLE "ConnectSyncIssue" ADD CONSTRAINT "ConnectSyncIssue_kind_check" CHECK ("kind" IN ('conflict', 'quarantined'));
ALTER TABLE "ConnectSyncIssue" ADD CONSTRAINT "ConnectSyncIssue_status_check" CHECK ("status" IN ('open', 'reviewed'));

-- A grant, a sync state and a review row belong to their connection's operator tenant; a grant's customer to that tenant too.
CREATE FUNCTION connect_sync_tenant_consistent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "ConnectConnection" WHERE "id" = NEW."connectionId" AND "tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION '% row of another tenant''s connection', TG_TABLE_NAME USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
-- A grant's customer belongs to the grant's operator tenant too (its own function: NEW has a customerId only here).
CREATE FUNCTION connect_tenant_grant_customer() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" WHERE "id" = NEW."customerId" AND "tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'a tenant grant names a customer of another tenant' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_tenant_grant_tenant BEFORE INSERT OR UPDATE ON "ConnectTenantGrant" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_tenant_grant_customer BEFORE INSERT OR UPDATE ON "ConnectTenantGrant" FOR EACH ROW EXECUTE FUNCTION connect_tenant_grant_customer();
CREATE TRIGGER connect_sync_state_tenant BEFORE INSERT OR UPDATE ON "ConnectSyncState" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_sync_issue_tenant BEFORE INSERT OR UPDATE ON "ConnectSyncIssue" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();

CREATE FUNCTION connect_sync_customer_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" WHERE "id" = NEW."customerId" AND "tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION '% row names a customer of another tenant', TG_TABLE_NAME USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_sync_source_tenant BEFORE INSERT OR UPDATE ON "ConnectSyncSource" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();
CREATE TRIGGER connect_sync_customer_revision_tenant BEFORE INSERT OR UPDATE ON "ConnectSyncCustomerRevision" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();

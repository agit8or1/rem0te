-- 0.132 (sec.webhooks, §124; docs/security-webhooks.md): outbound security
-- event webhooks for PSA tools. Off by default: this migration creates no
-- webhook, so a fresh install sends nothing.
--
-- A webhook belongs to one business and receives only that business's
-- events. Its URL is a public HTTPS name (checked on save, and resolved and
-- checked on every send by common/safe-https.ts); its signing secret is
-- sealed (secret-box purpose rem0te-security-webhook-secret-v1) and never
-- shown. Deleting one keeps the row and its delivery log: the URL and the
-- secret are dropped, the host stays for the history. Only
-- SecurityWebhooksService and SecurityWebhookSweepService write these tables.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_WEBHOOK_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_WEBHOOK_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_WEBHOOK_DELETED';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_WEBHOOK_TESTED';

CREATE TABLE "SecurityWebhook" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "label" TEXT,
    "url" TEXT,
    "host" TEXT NOT NULL,
    "secretEnc" TEXT,
    "events" TEXT[] NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "activeSince" TIMESTAMP(3),
    "lastSequence" INTEGER NOT NULL DEFAULT 0,
    "droppedCount" INTEGER NOT NULL DEFAULT 0,
    "lastAttemptAt" TIMESTAMP(3),
    "lastSuccessAt" TIMESTAMP(3),
    "lastResult" TEXT,
    "failuresInRow" INTEGER NOT NULL DEFAULT 0,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedById" TEXT,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "deletedAt" TIMESTAMP(3),

    CONSTRAINT "SecurityWebhook_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityWebhook_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- The four events, in webhooks.ts WEBHOOK_EVENTS' order; at least one; never webhook.test.
    CONSTRAINT "SecurityWebhook_events" CHECK (
      cardinality("events") BETWEEN 1 AND 4
      AND "events" <@ ARRAY['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift']::TEXT[]
    ),
    CONSTRAINT "SecurityWebhook_label" CHECK (
      "label" IS NULL OR (char_length("label") BETWEEN 1 AND 60 AND "label" !~ '[[:cntrl:]]' AND "label" = btrim("label"))
    ),
    CONSTRAINT "SecurityWebhook_host" CHECK ("host" ~ '^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$'),
    -- https, or (the test stacks' loopback receiver) http to 127.0.0.1 only; never user info.
    CONSTRAINT "SecurityWebhook_url" CHECK (
      "url" IS NULL OR (char_length("url") <= 2048 AND ("url" ~ '^https://[^/@#?]+(/|$)' OR "url" ~ '^http://127\.0\.0\.1:[0-9]{2,5}(/|$)'))
    ),
    CONSTRAINT "SecurityWebhook_secret" CHECK ("secretEnc" IS NULL OR "secretEnc" ~ '^[0-9a-f]{24}:[0-9a-f]{32}:[0-9a-f]+$'),
    -- A live webhook has a URL and a secret (every delivery is signed); a deleted one has neither and is off.
    CONSTRAINT "SecurityWebhook_live" CHECK (
      ("deletedAt" IS NULL AND "url" IS NOT NULL AND "secretEnc" IS NOT NULL)
      OR ("deletedAt" IS NOT NULL AND "url" IS NULL AND "secretEnc" IS NULL AND "enabled" = false)
    ),
    CONSTRAINT "SecurityWebhook_active" CHECK (NOT "enabled" OR "activeSince" IS NOT NULL),
    CONSTRAINT "SecurityWebhook_counts" CHECK ("lastSequence" >= 0 AND "droppedCount" >= 0 AND "failuresInRow" >= 0)
);
CREATE INDEX "SecurityWebhook_customerId_idx" ON "SecurityWebhook"("customerId");

-- One delivery of one event to one webhook. `id` is the event id the
-- receiver sees; the body is stored as the exact bytes signed and sent, and
-- carries only ids, listed values and times (webhooks.ts eventData).
CREATE TABLE "SecurityWebhookDelivery" (
    "id" TEXT NOT NULL,
    "webhookId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "sequence" INTEGER NOT NULL,
    "sourceKey" TEXT NOT NULL,
    "endpointId" TEXT,
    "body" TEXT NOT NULL,
    "state" TEXT NOT NULL DEFAULT 'pending',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "claimedUntil" TIMESTAMP(3),
    "lastResult" TEXT,
    "lastAttemptAt" TIMESTAMP(3),
    "deliveredAt" TIMESTAMP(3),
    "finishedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityWebhookDelivery_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityWebhookDelivery_webhookId_fkey" FOREIGN KEY ("webhookId") REFERENCES "SecurityWebhook"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityWebhookDelivery_type" CHECK ("type" IN ('finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift')),
    CONSTRAINT "SecurityWebhookDelivery_state" CHECK ("state" IN ('pending', 'delivered', 'failed', 'expired', 'cancelled')),
    CONSTRAINT "SecurityWebhookDelivery_attempts" CHECK ("attempts" BETWEEN 0 AND 6),
    CONSTRAINT "SecurityWebhookDelivery_sequence" CHECK ("sequence" >= 1),
    CONSTRAINT "SecurityWebhookDelivery_source" CHECK ("sourceKey" ~ '^(finding|exception_granted|exception_ended|drift):[A-Za-z0-9_-]{8,64}$'),
    CONSTRAINT "SecurityWebhookDelivery_body" CHECK (octet_length("body") BETWEEN 2 AND 4096),
    CONSTRAINT "SecurityWebhookDelivery_finished" CHECK (
      ("state" = 'pending' AND "finishedAt" IS NULL AND "deliveredAt" IS NULL)
      OR ("state" = 'delivered' AND "finishedAt" IS NOT NULL AND "deliveredAt" IS NOT NULL)
      OR ("state" IN ('failed', 'expired', 'cancelled') AND "finishedAt" IS NOT NULL AND "deliveredAt" IS NULL)
    )
);
CREATE UNIQUE INDEX "SecurityWebhookDelivery_webhookId_sourceKey_key" ON "SecurityWebhookDelivery"("webhookId", "sourceKey");
CREATE UNIQUE INDEX "SecurityWebhookDelivery_webhookId_sequence_key" ON "SecurityWebhookDelivery"("webhookId", "sequence");
CREATE INDEX "SecurityWebhookDelivery_state_nextAttemptAt_idx" ON "SecurityWebhookDelivery"("state", "nextAttemptAt");
CREATE INDEX "SecurityWebhookDelivery_webhookId_createdAt_idx" ON "SecurityWebhookDelivery"("webhookId", "createdAt");

-- The history rows the sweep has already read (so each is fanned out once).
-- Kept for the scan window and a margin, then pruned by the sweep.
CREATE TABLE "SecurityWebhookScan" (
    "sourceKey" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "scannedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityWebhookScan_pkey" PRIMARY KEY ("sourceKey"),
    CONSTRAINT "SecurityWebhookScan_source" CHECK ("sourceKey" ~ '^(finding|exception_granted|exception_ended|drift):[A-Za-z0-9_-]{8,64}$')
);
CREATE INDEX "SecurityWebhookScan_scannedAt_idx" ON "SecurityWebhookScan"("scannedAt");

-- What the sweep scans by: each history table by business and time.
CREATE INDEX IF NOT EXISTS "SecurityPolicyDrift_customerId_at_idx" ON "SecurityPolicyDrift"("customerId", "at");
CREATE INDEX IF NOT EXISTS "SecurityException_customerId_createdAt_idx" ON "SecurityException"("customerId", "createdAt");
CREATE INDEX IF NOT EXISTS "SecurityException_customerId_endedAt_idx" ON "SecurityException"("customerId", "endedAt");

-- A webhook stays in its business's tenant.
CREATE FUNCTION security_webhook_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = NEW."customerId" AND c."tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'SecurityWebhook: business % is not in tenant %', NEW."customerId", NEW."tenantId" USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId") THEN
    RAISE EXCEPTION 'SecurityWebhook: a webhook never moves to another business' USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD."deletedAt" IS NOT NULL AND (NEW."deletedAt" IS DISTINCT FROM OLD."deletedAt" OR NEW."enabled") THEN
    RAISE EXCEPTION 'SecurityWebhook: a deleted webhook stays deleted' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_webhook_same_business BEFORE INSERT OR UPDATE ON "SecurityWebhook"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_same_business();

-- Deleting a webhook keeps its row and history; only its customer's deletion removes them.
CREATE FUNCTION security_webhook_keep() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId") THEN
    RAISE EXCEPTION '%: kept as history; a webhook is deleted by marking it deleted', TG_TABLE_NAME USING ERRCODE = 'check_violation';
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER security_webhook_keep BEFORE DELETE ON "SecurityWebhook"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_keep();
CREATE TRIGGER security_webhook_delivery_keep BEFORE DELETE ON "SecurityWebhookDelivery"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_keep();

-- A delivery is its webhook's business's, and only ever about a computer of that business.
CREATE FUNCTION security_webhook_delivery_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "SecurityWebhook" w WHERE w.id = NEW."webhookId" AND w."customerId" = NEW."customerId" AND w."tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: webhook % is not business %''s', NEW."webhookId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'INSERT' AND NEW."endpointId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM "Endpoint" e WHERE e.id = NEW."endpointId" AND e."customerId" = NEW."customerId") THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: computer % is not a computer of business %', NEW."endpointId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW."body" IS DISTINCT FROM OLD."body" OR NEW."webhookId" IS DISTINCT FROM OLD."webhookId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
      OR NEW."sequence" IS DISTINCT FROM OLD."sequence" OR NEW."type" IS DISTINCT FROM OLD."type" OR NEW."sourceKey" IS DISTINCT FROM OLD."sourceKey") THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: what was queued is never changed' USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD."state" <> 'pending' AND NEW."state" IS DISTINCT FROM OLD."state" THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: a finished delivery stays finished' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_webhook_delivery_same_business BEFORE INSERT OR UPDATE ON "SecurityWebhookDelivery"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_delivery_same_business();

-- A computer that changes business takes no queued event with it: whatever
-- was waiting about it for the old business's webhooks is cancelled.
CREATE FUNCTION security_webhook_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    UPDATE "SecurityWebhookDelivery" SET "state" = 'cancelled', "finishedAt" = CURRENT_TIMESTAMP, "lastResult" = 'COMPUTER_MOVED'
      WHERE "endpointId" = NEW.id AND "state" = 'pending';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER endpoint_security_webhook_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_forget_on_move();

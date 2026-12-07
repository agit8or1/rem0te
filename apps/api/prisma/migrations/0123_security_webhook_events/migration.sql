-- 0.134 (Relay; §126; docs/security-webhooks.md, docs/security-scores.md,
-- docs/security-exceptions.md): three additions to the 0.132 security
-- webhooks (0121), none of which changes what an existing row says.
--
-- 1. sec.webhooks-replay: a person may resend a delivery that is final
--    (failed after its tries, or expired). The resend starts a new attempt
--    series ON THE SAME DELIVERY ROW, because that row's id is the event id
--    the receiver deduplicates on and its body (with its per-webhook
--    sequence) is the exact signed bytes: a second row would need a second
--    id for the same event, and would break 0121's unique (webhook, source)
--    and (webhook, sequence). What the earlier series ended as is copied,
--    first and in the same transaction, into SecurityWebhookResend, which
--    is insert-only and kept as history, with who asked and when.
--    0121's "a finished delivery stays finished" is amended narrowly: the
--    one transition it now allows is failed/expired → pending, only when
--    the series moves up by exactly one, a SecurityWebhookResend row for
--    that series already exists, the tries restart at zero, the webhook is
--    on and not deleted, and the computer (if any) is still the business's.
--    The body, id, type, sequence, source and business still never change.
-- 2. sec.webhook-exception-expiring: the `exception.expiring` event.
-- 3. sec.webhooks-score-events: the `score.band_changed` event, from a new
--    history table, SecurityScoreBandChange, written only by the score
--    sweep at its daily upsert.
--
-- The event list is closed and widened everywhere at once: webhooks.ts
-- WEBHOOK_EVENTS, the two CHECKs below, the source-key CHECKs, §124/§126 and
-- the docs. SecurityException, its 0115 trigger and 0122's reminder claims
-- are not touched.

ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_WEBHOOK_RESENT';

-- ── The closed event list: six, in webhooks.ts WEBHOOK_EVENTS' order ──────
ALTER TABLE "SecurityWebhook" DROP CONSTRAINT "SecurityWebhook_events";
ALTER TABLE "SecurityWebhook" ADD CONSTRAINT "SecurityWebhook_events" CHECK (
  cardinality("events") BETWEEN 1 AND 6
  AND "events" <@ ARRAY['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed']::TEXT[]
);
ALTER TABLE "SecurityWebhookDelivery" DROP CONSTRAINT "SecurityWebhookDelivery_type";
ALTER TABLE "SecurityWebhookDelivery" ADD CONSTRAINT "SecurityWebhookDelivery_type" CHECK (
  "type" IN ('finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed')
);
-- webhooks.ts SOURCES, in order. An expiring key is the exception id, a dash and the threshold.
ALTER TABLE "SecurityWebhookDelivery" DROP CONSTRAINT "SecurityWebhookDelivery_source";
ALTER TABLE "SecurityWebhookDelivery" ADD CONSTRAINT "SecurityWebhookDelivery_source" CHECK (
  "sourceKey" ~ '^(finding|exception_granted|exception_ended|drift|exception_expiring|score_band):[A-Za-z0-9_-]{8,64}$'
);
ALTER TABLE "SecurityWebhookScan" DROP CONSTRAINT "SecurityWebhookScan_source";
ALTER TABLE "SecurityWebhookScan" ADD CONSTRAINT "SecurityWebhookScan_source" CHECK (
  "sourceKey" ~ '^(finding|exception_granted|exception_ended|drift|exception_expiring|score_band):[A-Za-z0-9_-]{8,64}$'
);

-- ── Resend: the attempt series ────────────────────────────────────────────
-- `series` 0 is the first; each resend adds one, at most three (webhooks.ts
-- MAX_RESENDS). `seriesStartedAt` is when the current series began (null:
-- when the delivery was queued); the 72-hour expiry counts from it.
ALTER TABLE "SecurityWebhookDelivery" ADD COLUMN "series" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "SecurityWebhookDelivery" ADD COLUMN "seriesStartedAt" TIMESTAMP(3);
ALTER TABLE "SecurityWebhookDelivery" ADD CONSTRAINT "SecurityWebhookDelivery_series" CHECK (
  "series" BETWEEN 0 AND 3 AND (("series" = 0) = ("seriesStartedAt" IS NULL))
);

-- One row per resend: who asked, when, and what the series before it ended as.
CREATE TABLE "SecurityWebhookResend" (
    "id" TEXT NOT NULL,
    "deliveryId" TEXT NOT NULL,
    "webhookId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "series" INTEGER NOT NULL,
    "requestedById" TEXT NOT NULL,
    "requestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "previousState" TEXT NOT NULL,
    "previousAttempts" INTEGER NOT NULL,
    "previousResult" TEXT,
    "previousLastAttemptAt" TIMESTAMP(3),
    "previousFinishedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SecurityWebhookResend_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityWebhookResend_deliveryId_fkey" FOREIGN KEY ("deliveryId") REFERENCES "SecurityWebhookDelivery"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityWebhookResend_series" CHECK ("series" BETWEEN 1 AND 3),
    -- webhooks.ts RESENDABLE_STATES: never a cancelled, pending or delivered one.
    CONSTRAINT "SecurityWebhookResend_previous" CHECK ("previousState" IN ('failed', 'expired') AND "previousAttempts" BETWEEN 0 AND 6),
    CONSTRAINT "SecurityWebhookResend_result" CHECK ("previousResult" IS NULL OR char_length("previousResult") <= 40)
);
-- Each series is started once.
CREATE UNIQUE INDEX "SecurityWebhookResend_deliveryId_series_key" ON "SecurityWebhookResend"("deliveryId", "series");
CREATE INDEX "SecurityWebhookResend_webhookId_requestedAt_idx" ON "SecurityWebhookResend"("webhookId", "requestedAt");

-- A resend is its delivery's: the same webhook, business and tenant, from a
-- final state the delivery is actually in, for the next series.
CREATE FUNCTION security_webhook_resend_same_delivery() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM "SecurityWebhookDelivery" d
    WHERE d.id = NEW."deliveryId" AND d."webhookId" = NEW."webhookId" AND d."customerId" = NEW."customerId" AND d."tenantId" = NEW."tenantId"
      AND d."state" = NEW."previousState" AND d."series" + 1 = NEW."series"
  ) THEN
    RAISE EXCEPTION 'SecurityWebhookResend: delivery % is not a final delivery of webhook % for series %', NEW."deliveryId", NEW."webhookId", NEW."series" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_webhook_resend_same_delivery BEFORE INSERT ON "SecurityWebhookResend"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_resend_same_delivery();

-- A resend record is never edited, and kept while its business exists (0121's function).
CREATE FUNCTION security_webhook_resend_no_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'SecurityWebhookResend: a resend record is never edited' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_webhook_resend_no_update BEFORE UPDATE ON "SecurityWebhookResend"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_resend_no_update();
CREATE TRIGGER security_webhook_resend_keep BEFORE DELETE ON "SecurityWebhookResend"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_keep();

-- 0121's delivery rule, re-made with exactly one more transition (above).
-- Everything it refused before it still refuses, word for word, and the new
-- columns move only with that transition.
CREATE OR REPLACE FUNCTION security_webhook_delivery_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "SecurityWebhook" w WHERE w.id = NEW."webhookId" AND w."customerId" = NEW."customerId" AND w."tenantId" = NEW."tenantId") THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: webhook % is not business %''s', NEW."webhookId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'INSERT' AND NEW."endpointId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM "Endpoint" e WHERE e.id = NEW."endpointId" AND e."customerId" = NEW."customerId") THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: computer % is not a computer of business %', NEW."endpointId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'INSERT' AND (NEW."series" <> 0 OR NEW."seriesStartedAt" IS NOT NULL) THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: a delivery is queued as its first series' USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW."body" IS DISTINCT FROM OLD."body" OR NEW."webhookId" IS DISTINCT FROM OLD."webhookId" OR NEW."customerId" IS DISTINCT FROM OLD."customerId"
      OR NEW."sequence" IS DISTINCT FROM OLD."sequence" OR NEW."type" IS DISTINCT FROM OLD."type" OR NEW."sourceKey" IS DISTINCT FROM OLD."sourceKey") THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: what was queued is never changed' USING ERRCODE = 'check_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD."state" <> 'pending' AND NEW."state" IS DISTINCT FROM OLD."state" THEN
    -- 0.134: the one way back — a resend (see the header).
    IF NOT (
      OLD."state" IN ('failed', 'expired') AND NEW."state" = 'pending'
      AND NEW."series" = OLD."series" + 1 AND NEW."attempts" = 0 AND NEW."seriesStartedAt" IS NOT NULL
      AND EXISTS (SELECT 1 FROM "SecurityWebhookResend" r WHERE r."deliveryId" = NEW.id AND r."series" = NEW."series")
      AND EXISTS (SELECT 1 FROM "SecurityWebhook" w WHERE w.id = NEW."webhookId" AND w."enabled" AND w."deletedAt" IS NULL)
      AND (NEW."endpointId" IS NULL OR EXISTS (SELECT 1 FROM "Endpoint" e WHERE e.id = NEW."endpointId" AND e."customerId" = NEW."customerId"))
    ) THEN
      RAISE EXCEPTION 'SecurityWebhookDelivery: a finished delivery stays finished' USING ERRCODE = 'check_violation';
    END IF;
  ELSIF TG_OP = 'UPDATE' AND (NEW."series" IS DISTINCT FROM OLD."series" OR NEW."seriesStartedAt" IS DISTINCT FROM OLD."seriesStartedAt") THEN
    RAISE EXCEPTION 'SecurityWebhookDelivery: a series starts only with a resend' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;

-- ── Score band changes ─────────────────────────────────────────────────────
-- One row per move of one computer's posture or health band, written only
-- by SecurityScoresService at its daily upsert (band-changes.ts decides).
-- A null band is "not enough evidence", a band of its own.
CREATE TABLE "SecurityScoreBandChange" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "score" TEXT NOT NULL,
    "fromBand" TEXT,
    "toBand" TEXT,
    "scoresVersion" INTEGER NOT NULL,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityScoreBandChange_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityScoreBandChange_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- band-changes.ts SCORE_KINDS, in order.
    CONSTRAINT "SecurityScoreBandChange_score" CHECK ("score" IN ('posture', 'health')),
    -- scores.ts BANDS, in order (both columns); null is not enough evidence.
    CONSTRAINT "SecurityScoreBandChange_from" CHECK ("fromBand" IS NULL OR "fromBand" IN ('excellent', 'good', 'needs_attention', 'poor', 'critical')),
    CONSTRAINT "SecurityScoreBandChange_to" CHECK ("toBand" IS NULL OR "toBand" IN ('excellent', 'good', 'needs_attention', 'poor', 'critical')),
    -- A row is a change: never the same band again.
    CONSTRAINT "SecurityScoreBandChange_change" CHECK ("fromBand" IS DISTINCT FROM "toBand"),
    CONSTRAINT "SecurityScoreBandChange_version" CHECK ("scoresVersion" BETWEEN 1 AND 1000)
);
CREATE INDEX "SecurityScoreBandChange_customerId_at_idx" ON "SecurityScoreBandChange"("customerId", "at");
CREATE INDEX "SecurityScoreBandChange_endpointId_at_idx" ON "SecurityScoreBandChange"("endpointId", "at");

-- In the computer's own business and tenant (the 0113 function).
CREATE TRIGGER security_score_band_change_same_business BEFORE INSERT ON "SecurityScoreBandChange"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();

-- History: never edited.
CREATE FUNCTION security_score_band_change_no_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'SecurityScoreBandChange: a band change is never edited' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_score_band_change_no_update BEFORE UPDATE ON "SecurityScoreBandChange"
  FOR EACH ROW EXECUTE FUNCTION security_score_band_change_no_update();

-- A computer that changes business leaves its band history behind, as it
-- leaves its score rows (0114) and drift history (0119).
CREATE FUNCTION security_score_band_change_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    DELETE FROM "SecurityScoreBandChange" WHERE "endpointId" = NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_score_band_change_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION security_score_band_change_forget_on_move();

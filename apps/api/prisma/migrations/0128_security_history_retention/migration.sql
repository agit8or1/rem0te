-- 0.139 (Archive, §131): 400-day retention for the security webhook delivery
-- log (roadmap sec.webhooks-delivery-retention), the owner's decision of
-- 2026-12-08.
--
-- 0121 made the delivery log history: a delivery (and, from 0123, its resend
-- record) may be deleted only once its business is gone. This migration
-- allows exactly one more deletion, the retention sweep's, and nothing else:
--
--   * only inside a transaction that set `rem0te.security_prune` to 'on'
--     locally (set_config(..., true)); the retention sweep is the only code
--     that sets it;
--   * a delivery only in a final state (delivered, failed, expired,
--     cancelled), never pending, whose finish, creation and last attempt are
--     all older than 400 days, and only once it has no resend record left;
--   * a resend record only when it is itself older than 400 days and its
--     delivery is one the rule above would delete.
--
-- Every other refusal stays word for word: without the flag, or for a row
-- that is pending or younger, the message is 0121's. SecurityWebhook keeps
-- 0121's security_webhook_keep() unchanged. The finding history
-- (SecurityFindingEvent) and the daily scores (EndpointScoreDaily) have no
-- delete trigger (0113, 0114), so they need nothing here. The 400 days are
-- retention-policy.ts's SECURITY_HISTORY_RETENTION_DAYS (§131 holds them
-- equal). Columns are timestamp(3) in UTC, so "now" is taken in UTC.

CREATE FUNCTION security_webhook_delivery_keep() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId") THEN
    RETURN OLD;
  END IF;
  IF current_setting('rem0te.security_prune', true) = 'on'
     AND OLD."state" IN ('delivered', 'failed', 'expired', 'cancelled')
     AND OLD."finishedAt" < (now() AT TIME ZONE 'UTC') - interval '400 days'
     AND OLD."createdAt" < (now() AT TIME ZONE 'UTC') - interval '400 days'
     AND (OLD."lastAttemptAt" IS NULL OR OLD."lastAttemptAt" < (now() AT TIME ZONE 'UTC') - interval '400 days')
     AND NOT EXISTS (SELECT 1 FROM "SecurityWebhookResend" r WHERE r."deliveryId" = OLD.id) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION '%: kept as history; a webhook is deleted by marking it deleted', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END $$;

CREATE FUNCTION security_webhook_resend_keep() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "Customer" c WHERE c.id = OLD."customerId") THEN
    RETURN OLD;
  END IF;
  IF current_setting('rem0te.security_prune', true) = 'on'
     AND OLD."requestedAt" < (now() AT TIME ZONE 'UTC') - interval '400 days'
     AND EXISTS (
       SELECT 1 FROM "SecurityWebhookDelivery" d
       WHERE d.id = OLD."deliveryId"
         AND d."state" IN ('delivered', 'failed', 'expired', 'cancelled')
         AND d."finishedAt" < (now() AT TIME ZONE 'UTC') - interval '400 days'
         AND d."createdAt" < (now() AT TIME ZONE 'UTC') - interval '400 days'
         AND (d."lastAttemptAt" IS NULL OR d."lastAttemptAt" < (now() AT TIME ZONE 'UTC') - interval '400 days')
     ) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION '%: kept as history; a webhook is deleted by marking it deleted', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END $$;

DROP TRIGGER security_webhook_delivery_keep ON "SecurityWebhookDelivery";
CREATE TRIGGER security_webhook_delivery_keep BEFORE DELETE ON "SecurityWebhookDelivery"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_delivery_keep();

DROP TRIGGER security_webhook_resend_keep ON "SecurityWebhookResend";
CREATE TRIGGER security_webhook_resend_keep BEFORE DELETE ON "SecurityWebhookResend"
  FOR EACH ROW EXECUTE FUNCTION security_webhook_resend_keep();

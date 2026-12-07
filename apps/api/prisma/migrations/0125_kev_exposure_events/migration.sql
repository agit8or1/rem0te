-- 0.136 (Beacon; §128; docs/vulnerabilities.md, docs/security-webhooks.md):
-- the `kev.exposure_changed` security webhook event (sec.webhooks-kev-events).
--
-- A computer's exposure to a CISA known-exploited (KEV) CVE begins when a
-- fresh, decided Windows Update scan names a CVE the KEV catalogue lists, and
-- ends when a later decided scan no longer names it, or the catalogue no
-- longer lists it. Only while the KEV feed is on and fresh: an off, unfetched
-- or stale feed, and an unknown or stale scan, record nothing either way
-- (security-center/kev-exposure.ts decides). Each change is one row of a new
-- insert-only history, SecurityKevExposureChange, written only by
-- SecurityKevExposureService from the score sweep. The webhook sweep reads it
-- as it reads every other history (0121, 0123); no other writer changes.
--
-- The event list is closed and widened everywhere at once: webhooks.ts
-- WEBHOOK_EVENTS and SOURCES, the four CHECKs below (0123's, re-made with a
-- seventh event and source), §124/§126/§128 and the docs. `webhook.test`
-- stays out of every one of them. Nothing else in 0121 or 0123 changes.

-- ── The closed event list: seven, in webhooks.ts WEBHOOK_EVENTS' order ────
ALTER TABLE "SecurityWebhook" DROP CONSTRAINT "SecurityWebhook_events";
ALTER TABLE "SecurityWebhook" ADD CONSTRAINT "SecurityWebhook_events" CHECK (
  cardinality("events") BETWEEN 1 AND 7
  AND "events" <@ ARRAY['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed', 'kev.exposure_changed']::TEXT[]
);
ALTER TABLE "SecurityWebhookDelivery" DROP CONSTRAINT "SecurityWebhookDelivery_type";
ALTER TABLE "SecurityWebhookDelivery" ADD CONSTRAINT "SecurityWebhookDelivery_type" CHECK (
  "type" IN ('finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed', 'kev.exposure_changed')
);
-- webhooks.ts SOURCES, in order.
ALTER TABLE "SecurityWebhookDelivery" DROP CONSTRAINT "SecurityWebhookDelivery_source";
ALTER TABLE "SecurityWebhookDelivery" ADD CONSTRAINT "SecurityWebhookDelivery_source" CHECK (
  "sourceKey" ~ '^(finding|exception_granted|exception_ended|drift|exception_expiring|score_band|kev_exposure):[A-Za-z0-9_-]{8,64}$'
);
ALTER TABLE "SecurityWebhookScan" DROP CONSTRAINT "SecurityWebhookScan_source";
ALTER TABLE "SecurityWebhookScan" ADD CONSTRAINT "SecurityWebhookScan_source" CHECK (
  "sourceKey" ~ '^(finding|exception_granted|exception_ended|drift|exception_expiring|score_band|kev_exposure):[A-Za-z0-9_-]{8,64}$'
);

-- ── KEV exposure history ───────────────────────────────────────────────────
CREATE TABLE "SecurityKevExposureChange" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "cveId" TEXT NOT NULL,
    "exposed" BOOLEAN NOT NULL,
    "cause" TEXT NOT NULL,
    "previousId" TEXT,
    "scannedAt" TIMESTAMP(3) NOT NULL,
    "kevDateAdded" DATE,
    "kevDueDate" DATE,
    "ransomware" BOOLEAN,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityKevExposureChange_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityKevExposureChange_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- vulnerabilities.ts CVE_RE.
    CONSTRAINT "SecurityKevExposureChange_cve" CHECK ("cveId" ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    -- kev-exposure.ts KEV_CAUSES, in order: `offered` opens, the other two end.
    CONSTRAINT "SecurityKevExposureChange_cause" CHECK ("cause" IN ('offered', 'not_offered', 'kev_removed')),
    -- An open carries the catalogue's facts; an end carries none.
    CONSTRAINT "SecurityKevExposureChange_shape" CHECK (
      ("exposed" AND "cause" = 'offered' AND "kevDateAdded" IS NOT NULL AND "kevDueDate" IS NOT NULL AND "ransomware" IS NOT NULL)
      OR (NOT "exposed" AND "cause" IN ('not_offered', 'kev_removed') AND "kevDateAdded" IS NULL AND "kevDueDate" IS NULL AND "ransomware" IS NULL)
    ),
    -- An end always follows the open it ends.
    CONSTRAINT "SecurityKevExposureChange_follows" CHECK ("exposed" OR "previousId" IS NOT NULL)
);
-- Each row is followed at most once; a computer's first row for a CVE is written once.
CREATE UNIQUE INDEX "SecurityKevExposureChange_previousId_key" ON "SecurityKevExposureChange"("previousId");
CREATE UNIQUE INDEX "SecurityKevExposureChange_first_key" ON "SecurityKevExposureChange"("endpointId", "cveId") WHERE "previousId" IS NULL;
CREATE INDEX "SecurityKevExposureChange_customerId_at_idx" ON "SecurityKevExposureChange"("customerId", "at");
CREATE INDEX "SecurityKevExposureChange_endpointId_cveId_at_idx" ON "SecurityKevExposureChange"("endpointId", "cveId", "at");

-- In the computer's own business and tenant (the 0113 function).
CREATE TRIGGER security_kev_exposure_change_same_business BEFORE INSERT ON "SecurityKevExposureChange"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();

-- A row continues its own chain: it follows the newest row of the same
-- computer and CVE, which said the opposite, and comes after it.
CREATE FUNCTION security_kev_exposure_change_follows() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE last RECORD;
BEGIN
  SELECT c.id, c."exposed", c."at" INTO last FROM "SecurityKevExposureChange" c
    WHERE c."endpointId" = NEW."endpointId" AND c."cveId" = NEW."cveId" ORDER BY c."at" DESC, c.id DESC LIMIT 1;
  IF last.id IS NULL THEN
    IF NEW."previousId" IS NOT NULL OR NOT NEW."exposed" THEN
      RAISE EXCEPTION 'SecurityKevExposureChange: a first row opens an exposure' USING ERRCODE = 'check_violation';
    END IF;
  ELSIF NEW."previousId" IS DISTINCT FROM last.id OR NEW."exposed" = last."exposed" OR NEW."at" <= last."at" THEN
    RAISE EXCEPTION 'SecurityKevExposureChange: a row follows the newest row of the same computer and CVE, and says the opposite' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_kev_exposure_change_follows BEFORE INSERT ON "SecurityKevExposureChange"
  FOR EACH ROW EXECUTE FUNCTION security_kev_exposure_change_follows();

-- History: never edited.
CREATE FUNCTION security_kev_exposure_change_no_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'SecurityKevExposureChange: an exposure change is never edited' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_kev_exposure_change_no_update BEFORE UPDATE ON "SecurityKevExposureChange"
  FOR EACH ROW EXECUTE FUNCTION security_kev_exposure_change_no_update();

-- A computer that changes business leaves its exposure history behind, as it
-- leaves its band history (0123) and drift history (0119).
CREATE FUNCTION security_kev_exposure_change_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    DELETE FROM "SecurityKevExposureChange" WHERE "endpointId" = NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_kev_exposure_change_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION security_kev_exposure_change_forget_on_move();

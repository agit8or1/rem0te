-- 0.156 (§148; docs/security-webhooks.md, docs/PUBLIC-API.md): the
-- `remediation.closed` security webhook event (sec.webhooks-remediation-events).
--
-- A PSA's fix request (0138) closes once: dismissed by a person, or (0141)
-- resolved by Rem0te when its finding next reads a fresh pass. Until now the
-- PSA learnt that only by reading the request back. The webhook sweep reads
-- only insert-only history (0121, §124), and a request row is updated when it
-- closes, so each close now also writes one row of a new insert-only
-- history, SecurityRemediationClose, in the same transaction as the
-- conditional close and its audit row. Written only by
-- SecurityRemediationRequestsService (dismiss and resolvePassed); the sweep
-- reads it as it reads every other history.
--
-- A close row carries ids, the control, the closed state and three times.
-- Never the note, the PSA's reference or who dismissed it: there is no column
-- for any of them.
--
-- The event list is closed and widened everywhere at once: webhooks.ts
-- WEBHOOK_EVENTS and SOURCES, the four CHECKs below (0125's, re-made with an
-- eighth event and source), §124/§148 and the docs. `webhook.test` stays out
-- of every one of them. Nothing else in 0121, 0123 or 0125 changes.

-- ── The closed event list: eight, in webhooks.ts WEBHOOK_EVENTS' order ────
ALTER TABLE "SecurityWebhook" DROP CONSTRAINT "SecurityWebhook_events";
ALTER TABLE "SecurityWebhook" ADD CONSTRAINT "SecurityWebhook_events" CHECK (
  cardinality("events") BETWEEN 1 AND 8
  AND "events" <@ ARRAY['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed', 'kev.exposure_changed', 'remediation.closed']::TEXT[]
);
ALTER TABLE "SecurityWebhookDelivery" DROP CONSTRAINT "SecurityWebhookDelivery_type";
ALTER TABLE "SecurityWebhookDelivery" ADD CONSTRAINT "SecurityWebhookDelivery_type" CHECK (
  "type" IN ('finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed', 'kev.exposure_changed', 'remediation.closed')
);
-- webhooks.ts SOURCES, in order. A close's key is its request id.
ALTER TABLE "SecurityWebhookDelivery" DROP CONSTRAINT "SecurityWebhookDelivery_source";
ALTER TABLE "SecurityWebhookDelivery" ADD CONSTRAINT "SecurityWebhookDelivery_source" CHECK (
  "sourceKey" ~ '^(finding|exception_granted|exception_ended|drift|exception_expiring|score_band|kev_exposure|remediation_closed):[A-Za-z0-9_-]{8,64}$'
);
ALTER TABLE "SecurityWebhookScan" DROP CONSTRAINT "SecurityWebhookScan_source";
ALTER TABLE "SecurityWebhookScan" ADD CONSTRAINT "SecurityWebhookScan_source" CHECK (
  "sourceKey" ~ '^(finding|exception_granted|exception_ended|drift|exception_expiring|score_band|kev_exposure|remediation_closed):[A-Za-z0-9_-]{8,64}$'
);

-- ── The close history ─────────────────────────────────────────────────────
CREATE TABLE "SecurityRemediationClose" (
    "requestId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "controlId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "requestedAt" TIMESTAMP(3) NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "evidenceAt" TIMESTAMP(3),

    -- One close per request. It goes with its request (a computer's move,
    -- its deletion, or 0140's 400-day prune of a dismissed request).
    CONSTRAINT "SecurityRemediationClose_pkey" PRIMARY KEY ("requestId"),
    CONSTRAINT "SecurityRemediationClose_requestId_fkey" FOREIGN KEY ("requestId") REFERENCES "SecurityRemediationRequest"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityRemediationClose_id_check" CHECK ("requestId" ~ '^[0-9a-f]{32}$'),
    CONSTRAINT "SecurityRemediationClose_control_check" CHECK ("controlId" ~ '^[a-z0-9_]+(\.[a-z0-9_]+){1,5}$' AND char_length("controlId") <= 80),
    -- remediation-request.ts CLOSED_STATES, in order.
    CONSTRAINT "SecurityRemediationClose_state_check" CHECK ("state" IN ('dismissed', 'resolved')),
    -- A resolution names the pass that closed it, read after the request; a dismissal names none.
    CONSTRAINT "SecurityRemediationClose_shape_check" CHECK (
      ("state" = 'dismissed' AND "evidenceAt" IS NULL)
      OR ("state" = 'resolved' AND "evidenceAt" IS NOT NULL AND "evidenceAt" > "requestedAt")
    ),
    CONSTRAINT "SecurityRemediationClose_after_check" CHECK ("at" >= "requestedAt")
);
CREATE INDEX "SecurityRemediationClose_customerId_at_idx" ON "SecurityRemediationClose"("customerId", "at");

-- In the computer's own business and tenant (the 0113 function).
CREATE TRIGGER security_remediation_close_same_business BEFORE INSERT ON "SecurityRemediationClose"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();

-- A close row only records a close that happened: its request is already
-- closed, in this state, at this time, and says the same about itself. The
-- service writes it after the conditional close, in the same transaction.
CREATE FUNCTION security_remediation_close_matches() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM "SecurityRemediationRequest" r
     WHERE r.id = NEW."requestId" AND r."tenantId" = NEW."tenantId" AND r."customerId" = NEW."customerId"
       AND r."endpointId" = NEW."endpointId" AND r."controlId" = NEW."controlId" AND r."requestedAt" = NEW."requestedAt"
       AND r."state" = NEW."state"
       AND ((NEW."state" = 'dismissed' AND r."dismissedAt" = NEW."at" AND NEW."evidenceAt" IS NULL)
         OR (NEW."state" = 'resolved' AND r."resolvedAt" = NEW."at" AND r."resolvedEvidenceAt" = NEW."evidenceAt"))
  ) THEN
    RAISE EXCEPTION 'SecurityRemediationClose: a close row records only its request''s own close, as stored' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_remediation_close_matches BEFORE INSERT ON "SecurityRemediationClose"
  FOR EACH ROW EXECUTE FUNCTION security_remediation_close_matches();

-- History: never edited.
CREATE FUNCTION security_remediation_close_no_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'SecurityRemediationClose: a close is never edited' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_remediation_close_no_update BEFORE UPDATE ON "SecurityRemediationClose"
  FOR EACH ROW EXECUTE FUNCTION security_remediation_close_no_update();

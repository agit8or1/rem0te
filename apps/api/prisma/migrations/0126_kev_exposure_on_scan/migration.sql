-- 0.137 (Lookout; §129; docs/vulnerabilities.md): KEV exposure changes are
-- recorded promptly (sec.kev-exposure-on-scan) and shown on a device's
-- Security tab (sec.kev-exposure-history-view).
--
-- From 0.137 SecurityKevExposureService.record is reached from three paths
-- that can meet on one computer: the score sweep (0.136), right after a
-- Windows Update scan is stored, and after a KEV refresh. The service takes
-- a per-computer advisory lock and reads its inputs again under it. This
-- migration makes the history itself serialise its writers on the same key,
-- so the chain check (0125's trigger) always sees the row another writer has
-- just committed, whoever wrote it and whether or not that writer took the
-- lock: the same transition can never be inserted twice. 0125's unique
-- `previousId` and one-first-row indexes still refuse a copy as well.
--
-- Nothing else in 0125 changes: its CHECKs, its no-update and move triggers
-- and the webhook event lists stay as they are. No row is written or edited.

-- The chain check, unchanged except that it first takes the writers' lock,
-- `hashtext('kev-exposure:' || endpointId)`, the key the service takes
-- (re-entrant for a writer that already holds it).
CREATE OR REPLACE FUNCTION security_kev_exposure_change_follows() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE last RECORD;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('kev-exposure:' || NEW."endpointId"));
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

-- The device's history, newest first (GET /endpoints/:id/security-vulnerabilities/kev-history).
CREATE INDEX "SecurityKevExposureChange_endpointId_at_idx" ON "SecurityKevExposureChange"("endpointId", "at");

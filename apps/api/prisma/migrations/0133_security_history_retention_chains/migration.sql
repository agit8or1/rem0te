-- 0.144 (Compost, §136): 400-day retention for the three chained security
-- histories (roadmap sec.kev-exposure-retention,
-- sec.band-drift-history-retention), the owner's decision of 2026-12-08.
--
-- SecurityKevExposureChange (0125), SecurityScoreBandChange (0123) and
-- SecurityPolicyDrift (0119) refuse every UPDATE and had no DELETE trigger at
-- all: their rows went only with their computer, their policy or a move of
-- the computer. That stays exactly so. This migration adds one BEFORE DELETE
-- guard per table that acts only inside a transaction that set
-- `rem0te.security_prune` to 'on' locally (0128's flag; the retention sweep
-- is the only code that sets it). With the flag, a row may be deleted only
-- when it is older than 400 days AND a strictly newer row of the same chain
-- exists, so the prune can never delete a chain's newest row:
--
--   SecurityKevExposureChange  chain = (endpointId, cveId). `record` reads
--                              each chain's newest row as the open set and
--                              names it as `previousId`; 0125/0126's chain
--                              trigger requires a new row to follow it.
--   SecurityPolicyDrift        chain = (endpointId, policyId). The drift
--                              writer, the drift alerts and "changed from …"
--                              read each chain's newest row; 0119's trigger
--                              requires a new row to follow it.
--   SecurityScoreBandChange    chain = (endpointId, score). No previousId,
--                              but the newest move of each score is kept
--                              the same way.
--
-- A deleted older row may leave a newer row's `previousId` naming an id that
-- is gone. Nothing joins on it (there is no foreign key), the unique index
-- still refuses a second follower of any row, and the first-row index is
-- only consulted for a chain with no row at all, which the guard never lets
-- the prune produce.
--
-- Without the flag nothing changes: a computer's move (the forget triggers),
-- a computer's or policy's deletion (ON DELETE CASCADE) delete as before. No
-- UPDATE trigger is touched, and no row is written or edited here. The 400
-- days are retention-policy.ts's SECURITY_HISTORY_RETENTION_DAYS (§136 holds
-- them equal). Columns are timestamp(3) in UTC, so "now" is taken in UTC.

CREATE FUNCTION security_kev_exposure_change_prune_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('rem0te.security_prune', true) IS DISTINCT FROM 'on' THEN
    RETURN OLD;
  END IF;
  IF OLD."at" < (now() AT TIME ZONE 'UTC') - interval '400 days'
     AND EXISTS (SELECT 1 FROM "SecurityKevExposureChange" x WHERE x."endpointId" = OLD."endpointId" AND x."cveId" = OLD."cveId" AND x."at" > OLD."at") THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'SecurityKevExposureChange: the retention prune deletes only rows older than 400 days that a newer row of the same chain follows' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_kev_exposure_change_prune_guard BEFORE DELETE ON "SecurityKevExposureChange"
  FOR EACH ROW EXECUTE FUNCTION security_kev_exposure_change_prune_guard();

CREATE FUNCTION security_score_band_change_prune_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('rem0te.security_prune', true) IS DISTINCT FROM 'on' THEN
    RETURN OLD;
  END IF;
  IF OLD."at" < (now() AT TIME ZONE 'UTC') - interval '400 days'
     AND EXISTS (SELECT 1 FROM "SecurityScoreBandChange" x WHERE x."endpointId" = OLD."endpointId" AND x."score" = OLD."score" AND x."at" > OLD."at") THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'SecurityScoreBandChange: the retention prune deletes only rows older than 400 days that a newer row of the same chain follows' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_score_band_change_prune_guard BEFORE DELETE ON "SecurityScoreBandChange"
  FOR EACH ROW EXECUTE FUNCTION security_score_band_change_prune_guard();

CREATE FUNCTION security_policy_drift_prune_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('rem0te.security_prune', true) IS DISTINCT FROM 'on' THEN
    RETURN OLD;
  END IF;
  IF OLD."at" < (now() AT TIME ZONE 'UTC') - interval '400 days'
     AND EXISTS (SELECT 1 FROM "SecurityPolicyDrift" x WHERE x."endpointId" = OLD."endpointId" AND x."policyId" = OLD."policyId" AND x."at" > OLD."at") THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'SecurityPolicyDrift: the retention prune deletes only rows older than 400 days that a newer row of the same chain follows' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_policy_drift_prune_guard BEFORE DELETE ON "SecurityPolicyDrift"
  FOR EACH ROW EXECUTE FUNCTION security_policy_drift_prune_guard();

-- The prune's "a newer row of the same chain exists" for band changes reads
-- by (endpointId, score, at); the other two chains already have that index
-- (0125's endpointId_cveId_at, 0119's endpointId_policyId_at).
CREATE INDEX "SecurityScoreBandChange_endpointId_score_at_idx" ON "SecurityScoreBandChange"("endpointId", "score", "at");

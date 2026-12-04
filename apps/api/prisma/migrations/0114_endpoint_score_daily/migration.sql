-- 0.122: daily Security Posture and Endpoint Health scores (sec.scores, §115).
--
-- One row per computer per UTC day, written only by SecurityScoresService's
-- sweep (SCORE_SWEEP), which upserts today's row and never another day's.
-- A score is null when there was not enough evidence (under 50% coverage),
-- and then so is its band. The closed lists below are security-center/
-- scores.ts's BANDS and CONFIDENCES, in order; §115 checks they agree.

CREATE TABLE "EndpointScoreDaily" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "day" DATE NOT NULL,
    "scoresVersion" INTEGER NOT NULL,
    "postureScore" INTEGER,
    "postureBand" TEXT,
    "postureCoverage" REAL,
    "postureConfidence" TEXT NOT NULL,
    "healthScore" INTEGER,
    "healthBand" TEXT,
    "healthCoverage" REAL,
    "healthConfidence" TEXT NOT NULL,
    "computedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "EndpointScoreDaily_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "EndpointScoreDaily_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "EndpointScoreDaily_version_check" CHECK ("scoresVersion" BETWEEN 1 AND 1000),
    CONSTRAINT "EndpointScoreDaily_score_range_check" CHECK (
        ("postureScore" IS NULL OR "postureScore" BETWEEN 0 AND 100)
        AND ("healthScore" IS NULL OR "healthScore" BETWEEN 0 AND 100)
    ),
    CONSTRAINT "EndpointScoreDaily_coverage_check" CHECK (
        ("postureCoverage" IS NULL OR "postureCoverage" BETWEEN 0 AND 1)
        AND ("healthCoverage" IS NULL OR "healthCoverage" BETWEEN 0 AND 1)
    ),
    CONSTRAINT "EndpointScoreDaily_confidence_check" CHECK (
        "postureConfidence" IN ('high', 'medium', 'low') AND "healthConfidence" IN ('high', 'medium', 'low')
    ),
    -- No number below half coverage, and no confidence above low without a number.
    CONSTRAINT "EndpointScoreDaily_evidence_check" CHECK (
        ("postureScore" IS NULL OR "postureCoverage" >= 0.5)
        AND ("healthScore" IS NULL OR "healthCoverage" >= 0.5)
        AND ("postureScore" IS NOT NULL OR "postureConfidence" = 'low')
        AND ("healthScore" IS NOT NULL OR "healthConfidence" = 'low')
    ),
    -- The band is the score's: Excellent 90–100, Good 80–89, Needs Attention 70–79, Poor 50–69, Critical 0–49.
    CONSTRAINT "EndpointScoreDaily_posture_band_check" CHECK (
        ("postureScore" IS NULL AND "postureBand" IS NULL)
        OR "postureBand" = CASE
            WHEN "postureScore" >= 90 THEN 'excellent' WHEN "postureScore" >= 80 THEN 'good'
            WHEN "postureScore" >= 70 THEN 'needs_attention' WHEN "postureScore" >= 50 THEN 'poor' ELSE 'critical' END
    ),
    CONSTRAINT "EndpointScoreDaily_health_band_check" CHECK (
        ("healthScore" IS NULL AND "healthBand" IS NULL)
        OR "healthBand" = CASE
            WHEN "healthScore" >= 90 THEN 'excellent' WHEN "healthScore" >= 80 THEN 'good'
            WHEN "healthScore" >= 70 THEN 'needs_attention' WHEN "healthScore" >= 50 THEN 'poor' ELSE 'critical' END
    ),
    CONSTRAINT "EndpointScoreDaily_bands_check" CHECK (
        ("postureBand" IS NULL OR "postureBand" IN ('excellent', 'good', 'needs_attention', 'poor', 'critical'))
        AND ("healthBand" IS NULL OR "healthBand" IN ('excellent', 'good', 'needs_attention', 'poor', 'critical'))
    )
);
CREATE UNIQUE INDEX "EndpointScoreDaily_endpointId_day_key" ON "EndpointScoreDaily"("endpointId", "day");
CREATE INDEX "EndpointScoreDaily_customerId_day_idx" ON "EndpointScoreDaily"("customerId", "day");

-- A score row belongs to the computer's own business and tenant (the 0113
-- function, which names the table in its message).
CREATE TRIGGER endpoint_score_daily_same_business BEFORE INSERT OR UPDATE ON "EndpointScoreDaily"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();

-- A past day is history: only today's row (UTC) may be written or rewritten.
CREATE FUNCTION endpoint_score_daily_today_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."day" <> (now() AT TIME ZONE 'UTC')::date OR (TG_OP = 'UPDATE' AND OLD."day" <> NEW."day") THEN
    RAISE EXCEPTION 'EndpointScoreDaily: only today''s row (UTC) may be written, not %', NEW."day" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER endpoint_score_daily_today_only BEFORE INSERT OR UPDATE ON "EndpointScoreDaily"
  FOR EACH ROW EXECUTE FUNCTION endpoint_score_daily_today_only();

-- A computer that changes business (or tenant, or returns to the unassigned
-- pool) leaves its score history behind, as it leaves its findings (0113).
CREATE FUNCTION endpoint_score_daily_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    DELETE FROM "EndpointScoreDaily" WHERE "endpointId" = NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER endpoint_score_daily_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION endpoint_score_daily_forget_on_move();

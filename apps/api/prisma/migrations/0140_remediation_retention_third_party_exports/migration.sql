-- 0.152 (§144). Two changes, one migration.
--
-- 1. sec.remediation-request-retention (docs/data-retention.md): dismissed
--    remediation requests (0138) are pruned by the retention sweep after the
--    owner's 400-day security history retention (decision of 2026-12-08).
--    Until now a request went only with its computer, its customer or a move
--    of the computer, and that stays exactly so. This adds one BEFORE DELETE
--    guard that acts only inside a transaction that set
--    `rem0te.security_prune` to 'on' locally (0128's flag; the retention sweep
--    is the only code that sets it). With the flag, a row may be deleted only
--    when it is dismissed AND was dismissed more than 400 days ago. An open
--    request is never pruned, however old: it is work someone still has to
--    decide.
--
-- 2. sec.vuln-third-party-exports (docs/security-reports.md): a report
--    schedule may attach the third-party (possible) view's two exports, by
--    product and by device, as CSV or JSON. 0135's CHECKs are re-made with
--    them; no existing schedule is touched.

CREATE FUNCTION security_remediation_request_prune_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF current_setting('rem0te.security_prune', true) IS DISTINCT FROM 'on' THEN
    RETURN OLD;
  END IF;
  IF OLD."state" = 'dismissed' AND OLD."dismissedAt" IS NOT NULL
     AND OLD."dismissedAt" < (now() AT TIME ZONE 'UTC') - interval '400 days' THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'SecurityRemediationRequest: the retention prune deletes only requests dismissed more than 400 days ago, never an open one' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_remediation_request_prune_guard BEFORE DELETE ON "SecurityRemediationRequest"
  FOR EACH ROW EXECUTE FUNCTION security_remediation_request_prune_guard();

-- The prune's one read: the oldest dismissed requests first.
CREATE INDEX "SecurityRemediationRequest_dismissed_prune" ON "SecurityRemediationRequest"("dismissedAt") WHERE "state" = 'dismissed';

-- The two exports join the schedulable reports (0135 named nine), the same
-- list, in order, as SCHEDULABLE_REPORTS.
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_report";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_report" CHECK ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time', 'security-summary', 'security-findings', 'security-devices', 'security-vulnerabilities', 'security-vulnerable-devices', 'security-third-party', 'security-third-party-devices'));

-- Each report's formats, as SCHEDULE_FORMATS (reports/schedule-formats.ts).
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_format";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_format" CHECK (
  ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time') AND "format" = 'csv')
  OR ("report" = 'security-summary' AND "format" = 'pdf')
  OR ("report" IN ('security-findings', 'security-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-vulnerabilities', 'security-vulnerable-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-third-party', 'security-third-party-devices') AND "format" IN ('csv', 'json'))
);

-- A third-party schedule keeps at most one closed filter (APP_FILTER_KEYS):
-- the products export none, the devices export one "state" (vuln-apps.ts
-- APP_STATES, in order). The service checks it with parseAppsQuery first;
-- this is the database's word on the same rule.
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_third_party_params" CHECK (
  ("report" <> 'security-third-party' OR "params" = '{}'::jsonb)
  AND ("report" <> 'security-third-party-devices' OR (
    ("params" - ARRAY['state']) = '{}'::jsonb AND ("params"->'state' IS NULL OR "params"->>'state' IN ('possible', 'none_found', 'unknown', 'not_applicable'))
  ))
);

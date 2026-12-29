-- 0.251 (§252). sec.app-lifecycle-exports (docs/security-reports.md,
-- docs/vulnerabilities.md): a report schedule may attach the End of support
-- view's two exports, by product line and by device, as CSV or JSON. 0140's
-- report and format CHECKs are re-made with them (placed before the
-- third-party pair, as SCHEDULABLE_REPORTS orders them); no existing schedule
-- is touched, and 0124's, 0135's, 0139's and 0140's other CHECKs stand.

-- The schedulable reports, the same list, in order, as SCHEDULABLE_REPORTS.
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_report";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_report" CHECK ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time', 'security-summary', 'security-findings', 'security-devices', 'security-vulnerabilities', 'security-vulnerable-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices', 'security-third-party', 'security-third-party-devices'));

-- Each report's formats, as SCHEDULE_FORMATS (reports/schedule-formats.ts).
ALTER TABLE "ReportSchedule" DROP CONSTRAINT "ReportSchedule_format";
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_format" CHECK (
  ("report" IN ('patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time') AND "format" = 'csv')
  OR ("report" = 'security-summary' AND "format" = 'pdf')
  OR ("report" IN ('security-findings', 'security-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-vulnerabilities', 'security-vulnerable-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-app-lifecycle', 'security-app-lifecycle-devices') AND "format" IN ('csv', 'json'))
  OR ("report" IN ('security-third-party', 'security-third-party-devices') AND "format" IN ('csv', 'json'))
);

-- An end-of-support schedule keeps at most one closed filter
-- (LIFECYCLE_FILTER_KEYS): the product-line export none, the devices export
-- one "state" (app-lifecycle.ts DEVICE_LIFECYCLE_STATES, in order). The
-- service checks it with parseLifecycleQuery first; this is the database's
-- word on the same rule.
ALTER TABLE "ReportSchedule" ADD CONSTRAINT "ReportSchedule_app_lifecycle_params" CHECK (
  ("report" <> 'security-app-lifecycle' OR "params" = '{}'::jsonb)
  AND ("report" <> 'security-app-lifecycle-devices' OR (
    ("params" - ARRAY['state']) = '{}'::jsonb AND ("params"->'state' IS NULL OR "params"->>'state' IN ('ended', 'ending', 'none_found', 'unknown', 'not_assessed'))
  ))
);

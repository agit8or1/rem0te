-- 0.239 (§235, mon.disk-forecast; docs/monitoring.md, docs/metric-history.md):
-- a monitor kind, DISK_FORECAST, raised by the monitoring sweep when a fixed
-- drive is forecast to be full within N days, from the volume history the
-- metric store already keeps (EndpointDiskSample, 0.33). No column is added
-- and nothing is written but the alert. Opt-in: no migration or code creates
-- such a monitor, and it is never in "Add recommended". One alert per drive.

ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'DISK_FORECAST';

-- 0.55's automatic-ticket rule lists the kinds a rule may name (0176 last
-- re-made it). A forecast alert is a computer alert like the others, so a
-- rule may name it; the list is otherwise unchanged, in order.
ALTER TABLE "MonitorTicketPolicy" DROP CONSTRAINT "MonitorTicketPolicy_kinds";
ALTER TABLE "MonitorTicketPolicy" ADD CONSTRAINT "MonitorTicketPolicy_kinds" CHECK (
    "kinds" IS NULL OR "kinds" <@ ARRAY['OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'AGENT_SILENT', 'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED', 'WARRANTY_EXPIRING', 'BACKUP_STALE', 'BACKUP_FAILED', 'DRILL_FAILED', 'RPO_EXCEEDED', 'SECURITY_POLICY_DRIFT', 'CREDENTIAL_ROTATION', 'DISK_FORECAST']::TEXT[]
);

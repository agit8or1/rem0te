-- 0.326 (§352, pm.os-support-fleet-warning, pm.quality-update-staleness;
-- docs/monitoring.md, docs/updates.md): a monitor kind, WINDOWS_SUPPORT,
-- raised by the monitoring sweep when a computer's Windows build no longer
-- receives security updates, stops receiving them within N days, or (when
-- the Security Update Guide feed is on and fresh) lacks a monthly update
-- Microsoft released more than N days ago. It reads only what is stored: the
-- inventory's caption, build and revision, the end-of-servicing table in the
-- code, and the guide's stored months. No column is added and nothing is
-- written but the alert. One alert per computer. Opt-in: no migration or
-- code creates such a monitor, and it is not in "Add recommended".

ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'WINDOWS_SUPPORT';

-- 0.55's automatic-ticket rule lists the kinds a rule may name (0184 last
-- re-made it). A Windows support alert is a computer alert like the others,
-- so a rule may name it; the list is otherwise unchanged, in order.
ALTER TABLE "MonitorTicketPolicy" DROP CONSTRAINT "MonitorTicketPolicy_kinds";
ALTER TABLE "MonitorTicketPolicy" ADD CONSTRAINT "MonitorTicketPolicy_kinds" CHECK (
    "kinds" IS NULL OR "kinds" <@ ARRAY['OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'AGENT_SILENT', 'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED', 'WARRANTY_EXPIRING', 'BACKUP_STALE', 'BACKUP_FAILED', 'DRILL_FAILED', 'RPO_EXCEEDED', 'SECURITY_POLICY_DRIFT', 'CREDENTIAL_ROTATION', 'DISK_FORECAST', 'WINDOWS_SUPPORT']::TEXT[]
);

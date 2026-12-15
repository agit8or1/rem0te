-- 0.211 (§206, sec.rotation-overdue-notify; docs/connecting.md, docs/monitoring.md):
-- a monitor kind, CREDENTIAL_ROTATION, raised by the monitoring sweep when a
-- staged RustDesk password rotation has not been acknowledged by the device
-- in time, or rotate after use gave up on the password in force. Read from
-- RustdeskNode's rotation columns (0147) and RotateAfterUseJob (0171); no
-- column is added and nothing holds a password. Opt-in: no migration or code
-- creates such a monitor, and it is never in "Add recommended". One alert per
-- computer.

ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'CREDENTIAL_ROTATION';

-- 0.55's automatic-ticket rule lists the kinds a rule may name (0122 last
-- re-made it). A rotation alert is a computer alert like the others, so a
-- rule may name it; the list is otherwise unchanged, in order.
ALTER TABLE "MonitorTicketPolicy" DROP CONSTRAINT "MonitorTicketPolicy_kinds";
ALTER TABLE "MonitorTicketPolicy" ADD CONSTRAINT "MonitorTicketPolicy_kinds" CHECK (
    "kinds" IS NULL OR "kinds" <@ ARRAY['OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'AGENT_SILENT', 'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED', 'WARRANTY_EXPIRING', 'BACKUP_STALE', 'BACKUP_FAILED', 'DRILL_FAILED', 'RPO_EXCEEDED', 'SECURITY_POLICY_DRIFT', 'CREDENTIAL_ROTATION']::TEXT[]
);

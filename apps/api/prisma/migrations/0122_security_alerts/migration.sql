-- 0.133 (Watchman; §125; docs/security-policies.md, docs/security-exceptions.md,
-- docs/monitoring.md): two opt-in security notifications.
--
-- 1. sec.policy-drift-alerts: a monitor kind, SECURITY_POLICY_DRIFT, raised
--    by the monitoring sweep from the stored drift history (0119's
--    SecurityPolicyDrift, written only by the score sweep). Opt-in: no
--    migration or code creates such a monitor, and it is never in "Add
--    recommended". One alert per computer and policy.
-- 2. sec.exception-reminders: expiry reminders for security exceptions
--    (0115), 14, 3 and 1 days before. Each threshold is claimed by inserting
--    a row here before the mail is sent; the unique index makes a reminder
--    go out at most once per exception per threshold.
--
-- SecurityException itself is not changed: its trigger (0115,
-- security_exception_end_only) still refuses every change but ending an open
-- exception. The claim lives in its own table so that rule needs no
-- exception.

ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'SECURITY_POLICY_DRIFT';
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'SECURITY_EXCEPTION_REMINDED';

-- 0.55's automatic-ticket rule lists the kinds a rule may name (0097 last
-- re-made it). A drift alert is a computer alert like the others, so a rule
-- may name it; the list is otherwise unchanged, in order.
ALTER TABLE "MonitorTicketPolicy" DROP CONSTRAINT "MonitorTicketPolicy_kinds";
ALTER TABLE "MonitorTicketPolicy" ADD CONSTRAINT "MonitorTicketPolicy_kinds" CHECK (
    "kinds" IS NULL OR "kinds" <@ ARRAY['OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'AGENT_SILENT', 'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED', 'WARRANTY_EXPIRING', 'BACKUP_STALE', 'BACKUP_FAILED', 'DRILL_FAILED', 'RPO_EXCEEDED', 'SECURITY_POLICY_DRIFT']::TEXT[]
);

CREATE TABLE "SecurityExceptionReminder" (
    "id" TEXT NOT NULL,
    "exceptionId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "days" INTEGER NOT NULL,
    "recipients" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SecurityExceptionReminder_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityExceptionReminder_exceptionId_fkey" FOREIGN KEY ("exceptionId") REFERENCES "SecurityException"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityExceptionReminder_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- The thresholds: exception-reminders.ts REMINDER_DAYS, in order.
    CONSTRAINT "SecurityExceptionReminder_days" CHECK ("days" IN (14, 3, 1)),
    CONSTRAINT "SecurityExceptionReminder_recipients" CHECK ("recipients" BETWEEN 0 AND 1000)
);
-- At most once per exception per threshold.
CREATE UNIQUE INDEX "SecurityExceptionReminder_exceptionId_days_key" ON "SecurityExceptionReminder"("exceptionId", "days");
CREATE INDEX "SecurityExceptionReminder_customerId_createdAt_idx" ON "SecurityExceptionReminder"("customerId", "createdAt");

-- A reminder belongs to its exception's business and tenant, and only an
-- open exception that has not yet expired is reminded.
CREATE FUNCTION security_exception_reminder_same_exception() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM "SecurityException" x
    WHERE x.id = NEW."exceptionId" AND x."customerId" = NEW."customerId" AND x."tenantId" = NEW."tenantId"
      AND x."endedAt" IS NULL AND x."expiresAt" > NEW."createdAt"
  ) THEN
    RAISE EXCEPTION 'SecurityExceptionReminder: exception % is not an open exception of business %', NEW."exceptionId", NEW."customerId" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_exception_reminder_same_exception BEFORE INSERT ON "SecurityExceptionReminder"
  FOR EACH ROW EXECUTE FUNCTION security_exception_reminder_same_exception();

-- A claim is never edited: changing its threshold would let a reminder go
-- out twice.
CREATE FUNCTION security_exception_reminder_no_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'SecurityExceptionReminder: a reminder claim is never edited' USING ERRCODE = 'check_violation';
END $$;
CREATE TRIGGER security_exception_reminder_no_update BEFORE UPDATE ON "SecurityExceptionReminder"
  FOR EACH ROW EXECUTE FUNCTION security_exception_reminder_no_update();

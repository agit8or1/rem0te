-- 0.303 (sec.application-control-scheduled-audit, §50, §272): the owner's
-- decision of 2026-12-27 widens §50 again. app_control_audit may now run with
-- no requester: once a day, only on a computer under an application-control
-- policy (diagnostics-catalog/security-schedule.ts APP_CONTROL_SCHEDULED_KEYS).
-- Its result is still shown only under computers:event_logs. 0113's list and
-- that one key, nothing else. No row is touched.
ALTER TABLE "DiagnosticRun" DROP CONSTRAINT "DiagnosticRun_automatic_keys_only";
ALTER TABLE "DiagnosticRun" ADD CONSTRAINT "DiagnosticRun_automatic_keys_only" CHECK (
    "requestedById" IS NOT NULL OR "key" IN (
        'process_list', 'service_list', 'network_adapters',
        'defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline',
        'app_control_audit'
    )
);

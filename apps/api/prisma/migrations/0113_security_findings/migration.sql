-- 0.120: Windows security checks and stored findings (sec.assessment-windows, §114).
--
-- Three changes:
--   1. one more read-only catalog key, security_baseline (§86's guard);
--   2. the owner's decision D1 of 2026-12-03: the security checks run once a
--      day per computer with no requester. This WIDENS §50: before 0.120 only
--      the three snapshot keys could run without a requester; now exactly
--      these nine can (diagnostics-catalog/security-schedule.ts AUTOMATIC_KEYS);
--   3. stored findings, one row per computer and control, and their status
--      history.

-- 1. The catalog stays closed in the database.
ALTER TABLE "DiagnosticRun" DROP CONSTRAINT "DiagnosticRun_key_catalog";
ALTER TABLE "DiagnosticRun" ADD CONSTRAINT "DiagnosticRun_key_catalog" CHECK ("key" IN (
    'refresh_inventory', 'disk_space', 'service_health', 'recent_system_errors',
    'top_processes', 'network_connectivity', 'dns_resolution', 'pending_updates', 'reboot_status',
    'process_list', 'service_list', 'network_adapters',
    'defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins',
    'dns_lookup', 'tcp_port', 'route_table', 'time_sync', 'windows_activation',
    'unexpected_shutdowns', 'scheduled_tasks', 'signed_in_sessions',
    'security_baseline'
));

-- 2. A run with no requester: the three snapshot keys (0.35) and the six
-- security keys (0.120), and nothing else. Event-log text, a full inventory
-- pass, a DNS lookup or a port test is still asked for by a person, or not
-- at all.
ALTER TABLE "DiagnosticRun" DROP CONSTRAINT "DiagnosticRun_automatic_snapshot_only";
ALTER TABLE "DiagnosticRun" ADD CONSTRAINT "DiagnosticRun_automatic_keys_only" CHECK (
    "requestedById" IS NOT NULL OR "key" IN (
        'process_list', 'service_list', 'network_adapters',
        'defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline'
    )
);

-- 3. Findings.
CREATE TABLE "EndpointSecurityFinding" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "controlId" TEXT NOT NULL,
    "category" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "evidence" TEXT NOT NULL,
    "basis" JSONB NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "method" TEXT NOT NULL,
    "runId" TEXT,
    "managedBy" TEXT,
    "checkedAt" TIMESTAMP(3) NOT NULL,
    "assessedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "statusSince" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "EndpointSecurityFinding_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "EndpointSecurityFinding_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    -- The closed lists of security-center/controls.ts, in order.
    CONSTRAINT "EndpointSecurityFinding_status_check" CHECK ("status" IN ('pass', 'fail', 'unknown', 'not_applicable')),
    CONSTRAINT "EndpointSecurityFinding_severity_check" CHECK ("severity" IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT "EndpointSecurityFinding_category_check" CHECK ("category" IN ('identity', 'endpoint_protection', 'patching', 'network', 'encryption', 'hardening', 'logging', 'application', 'configuration')),
    CONSTRAINT "EndpointSecurityFinding_method_check" CHECK ("method" IN ('palette_v1', 'baseline_v1')),
    CONSTRAINT "EndpointSecurityFinding_managed_check" CHECK ("managedBy" IS NULL OR "managedBy" IN ('group_policy', 'mdm')),
    CONSTRAINT "EndpointSecurityFinding_control_check" CHECK ("controlId" ~ '^[a-z0-9_]+(\.[a-z0-9_]+){1,5}$' AND char_length("controlId") <= 80),
    CONSTRAINT "EndpointSecurityFinding_fingerprint_check" CHECK ("fingerprint" ~ '^[0-9a-f]{64}$'),
    CONSTRAINT "EndpointSecurityFinding_evidence_check" CHECK (char_length("evidence") BETWEEN 1 AND 500),
    CONSTRAINT "EndpointSecurityFinding_basis_check" CHECK (jsonb_typeof("basis") = 'object' AND octet_length("basis"::text) <= 4096)
);
CREATE UNIQUE INDEX "EndpointSecurityFinding_endpointId_controlId_key" ON "EndpointSecurityFinding"("endpointId", "controlId");
CREATE INDEX "EndpointSecurityFinding_customerId_controlId_status_idx" ON "EndpointSecurityFinding"("customerId", "controlId", "status");

CREATE TABLE "SecurityFindingEvent" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "controlId" TEXT NOT NULL,
    "fromStatus" TEXT,
    "toStatus" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "checkedAt" TIMESTAMP(3) NOT NULL,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SecurityFindingEvent_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "SecurityFindingEvent_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "SecurityFindingEvent_status_check" CHECK (
        "toStatus" IN ('pass', 'fail', 'unknown', 'not_applicable')
        AND ("fromStatus" IS NULL OR "fromStatus" IN ('pass', 'fail', 'unknown', 'not_applicable'))
        AND "fromStatus" IS DISTINCT FROM "toStatus"
    ),
    CONSTRAINT "SecurityFindingEvent_control_check" CHECK ("controlId" ~ '^[a-z0-9_]+(\.[a-z0-9_]+){1,5}$' AND char_length("controlId") <= 80),
    CONSTRAINT "SecurityFindingEvent_fingerprint_check" CHECK ("fingerprint" ~ '^[0-9a-f]{64}$')
);
CREATE INDEX "SecurityFindingEvent_endpointId_at_idx" ON "SecurityFindingEvent"("endpointId", "at");
CREATE INDEX "SecurityFindingEvent_customerId_at_idx" ON "SecurityFindingEvent"("customerId", "at");

-- A finding and its history belong to the computer's own business and
-- tenant: a row naming any other is refused.
CREATE FUNCTION security_finding_same_business() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM "Endpoint" e WHERE e.id = NEW."endpointId" AND e."customerId" = NEW."customerId" AND e."tenantId" = NEW."tenantId"
  ) THEN
    RAISE EXCEPTION '%: computer % is not a computer of business % in tenant %', TG_TABLE_NAME, NEW."endpointId", NEW."customerId", NEW."tenantId" USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER security_finding_same_business BEFORE INSERT OR UPDATE ON "EndpointSecurityFinding"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();
CREATE TRIGGER security_finding_event_same_business BEFORE INSERT OR UPDATE ON "SecurityFindingEvent"
  FOR EACH ROW EXECUTE FUNCTION security_finding_same_business();

-- A computer that changes business (or tenant, or returns to the unassigned
-- pool) takes none of its findings with it: they were the old business's
-- evidence, and the next check judges it afresh.
CREATE FUNCTION security_finding_forget_on_move() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."customerId" IS DISTINCT FROM OLD."customerId" OR NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
    DELETE FROM "EndpointSecurityFinding" WHERE "endpointId" = NEW.id;
    DELETE FROM "SecurityFindingEvent" WHERE "endpointId" = NEW.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER endpoint_security_finding_forget AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"
  FOR EACH ROW EXECUTE FUNCTION security_finding_forget_on_move();

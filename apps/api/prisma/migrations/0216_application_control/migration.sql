-- 0.269 (§272, sec.application-control): application control on Windows,
-- AppLocker in audit mode by default. Additive: one more read-only
-- diagnostic key (app_control_audit, person-requested only: it is NOT added
-- to the automatic keys), three tables and two audit actions. No backfill,
-- no UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'APP_CONTROL_RULES_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'APP_CONTROL_REVIEW_RECORDED';

-- 1. The catalog stays closed in the database (0113's list and one key).
ALTER TABLE "DiagnosticRun" DROP CONSTRAINT "DiagnosticRun_key_catalog";
ALTER TABLE "DiagnosticRun" ADD CONSTRAINT "DiagnosticRun_key_catalog" CHECK ("key" IN (
    'refresh_inventory', 'disk_space', 'service_health', 'recent_system_errors',
    'top_processes', 'network_connectivity', 'dns_resolution', 'pending_updates', 'reboot_status',
    'process_list', 'service_list', 'network_adapters',
    'defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins',
    'dns_lookup', 'tcp_port', 'route_table', 'time_sync', 'windows_activation',
    'unexpected_shutdowns', 'scheduled_tasks', 'signed_in_sessions',
    'security_baseline',
    'app_control_audit'
));

-- 2. The rule set, its rules and the recorded reviews.
CREATE TABLE "AppControlRuleSet" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "collections" TEXT[] NOT NULL,
    "auditDays" INTEGER NOT NULL DEFAULT 14,
    "revision" INTEGER NOT NULL DEFAULT 1,
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "AppControlRuleSet_pkey" PRIMARY KEY ("customerId"),
    CONSTRAINT "AppControlRuleSet_auditDays_check" CHECK ("auditDays" IN (7, 14, 30)),
    CONSTRAINT "AppControlRuleSet_collections_check" CHECK (
        cardinality("collections") BETWEEN 1 AND 5
        AND "collections" <@ ARRAY['Exe', 'Msi', 'Script', 'Dll', 'Appx']::TEXT[]
    )
);
ALTER TABLE "AppControlRuleSet" ADD CONSTRAINT "AppControlRuleSet_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "AppControlRule" (
    "id" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "kind" TEXT NOT NULL,
    "collection" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "row" JSONB NOT NULL,
    "contentKey" TEXT NOT NULL,
    "source" TEXT NOT NULL DEFAULT 'manual',
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "AppControlRule_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "AppControlRule_kind_check" CHECK ("kind" IN ('publisher', 'path', 'hash')),
    CONSTRAINT "AppControlRule_collection_check" CHECK ("collection" IN ('Exe', 'Msi', 'Script', 'Dll', 'Appx')),
    CONSTRAINT "AppControlRule_action_check" CHECK ("action" IN ('Allow', 'Deny')),
    -- A path rule only allows (a deny names a publisher or a hash).
    CONSTRAINT "AppControlRule_path_allow_check" CHECK ("kind" <> 'path' OR "action" = 'Allow'),
    CONSTRAINT "AppControlRule_source_check" CHECK ("source" IN ('manual', 'event')),
    CONSTRAINT "AppControlRule_row_check" CHECK (jsonb_typeof("row") = 'object' AND "row"->>'kind' = "kind" AND "row"->>'collection' = "collection" AND "row"->>'action' = "action"),
    CONSTRAINT "AppControlRule_contentKey_check" CHECK ("contentKey" ~ '^[0-9a-f]{64}$')
);
ALTER TABLE "AppControlRule" ADD CONSTRAINT "AppControlRule_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
CREATE UNIQUE INDEX "AppControlRule_customerId_contentKey_key" ON "AppControlRule"("customerId", "contentKey");
CREATE INDEX "AppControlRule_customerId_createdAt_idx" ON "AppControlRule"("customerId", "createdAt");

CREATE TABLE "AppControlReview" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "auditedSha256" TEXT NOT NULL,
    "applyJobId" TEXT NOT NULL,
    "auditFrom" TIMESTAMP(3) NOT NULL,
    "eventsRunId" TEXT NOT NULL,
    "eventsAt" TIMESTAMP(3) NOT NULL,
    "wouldBlock" INTEGER NOT NULL,
    "wouldBlockGroups" INTEGER NOT NULL,
    "note" TEXT NOT NULL,
    "reviewedById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "AppControlReview_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "AppControlReview_sha_check" CHECK ("auditedSha256" ~ '^[0-9a-f]{64}$' AND "applyJobId" ~ '^[0-9a-f]{32}$'),
    CONSTRAINT "AppControlReview_counts_check" CHECK ("wouldBlock" >= 0 AND "wouldBlockGroups" >= 0),
    CONSTRAINT "AppControlReview_note_check" CHECK (char_length("note") BETWEEN 3 AND 1000),
    -- The events reviewed were read after the audit started.
    CONSTRAINT "AppControlReview_order_check" CHECK ("eventsAt" > "auditFrom")
);
ALTER TABLE "AppControlReview" ADD CONSTRAINT "AppControlReview_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AppControlReview" ADD CONSTRAINT "AppControlReview_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;
CREATE INDEX "AppControlReview_endpointId_createdAt_idx" ON "AppControlReview"("endpointId", "createdAt");
CREATE INDEX "AppControlReview_customerId_createdAt_idx" ON "AppControlReview"("customerId", "createdAt");

-- A recorded review is evidence: it is never rewritten.
CREATE FUNCTION "app_control_review_no_update"() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'AppControlReview rows are append-only (0.269, §272)';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER "AppControlReview_no_update" BEFORE UPDATE ON "AppControlReview"
    FOR EACH ROW EXECUTE FUNCTION "app_control_review_no_update"();

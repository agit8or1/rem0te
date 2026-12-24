-- 0.282 (§289, mdm.endpoint-correlation): identifiers a Windows computer
-- reports about itself (its Entra device id and join type from dsregcmd
-- /status, its MDM enrolment from the enrolment registry), and which of its
-- customer's MDM devices it is. Additive: seven nullable inventory columns,
-- one table and two audit actions. No backfill, no UPDATE, no DELETE of
-- existing rows. Nothing here reads, or makes possible a read of, Microsoft
-- Graph or Intune: every identifier comes from the device itself.
--
-- A correlation row is history. The current row of a computer is replaced by
-- ending it (current false, endedAt, endedReason) and adding a new one; an
-- ended row never changes again, and no row is deleted except with its
-- customer (a trigger). endpointId and mobileDeviceId are not foreign keys,
-- so retiring, re-enrolling or deleting a computer, or a provider dropping a
-- device, keeps the evidence.

ALTER TYPE "ActivityAction" ADD VALUE 'MDM_CORRELATION_CONFIRMED';
ALTER TYPE "ActivityAction" ADD VALUE 'MDM_CORRELATION_DISMISSED';

-- AlterTable
ALTER TABLE "EndpointInventory" ADD COLUMN     "entraDeviceId" TEXT,
ADD COLUMN     "entraJoinType" TEXT,
ADD COLUMN     "identityReadAt" TIMESTAMP(3),
ADD COLUMN     "mdmDeviceId" TEXT,
ADD COLUMN     "mdmEnrollmentId" TEXT,
ADD COLUMN     "mdmEnrollmentState" TEXT,
ADD COLUMN     "mdmProvider" TEXT;

-- CreateTable
CREATE TABLE "EndpointMdmLink" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "current" BOOLEAN NOT NULL DEFAULT true,
    "match" TEXT NOT NULL,
    "matchedBy" TEXT,
    "mobileDeviceId" TEXT,
    "targetLabel" TEXT,
    "serial" TEXT,
    "candidates" JSONB NOT NULL DEFAULT '[]',
    "candidateKey" TEXT NOT NULL,
    "competingEndpoints" INTEGER NOT NULL DEFAULT 0,
    "reason" TEXT NOT NULL,
    "review" TEXT,
    "reviewedById" TEXT,
    "reviewedAt" TIMESTAMP(3),
    "movedFromEndpointId" TEXT,
    "evaluatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "endedAt" TIMESTAMP(3),
    "endedReason" TEXT,

    CONSTRAINT "EndpointMdmLink_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "EndpointMdmLink_endpointId_createdAt_idx" ON "EndpointMdmLink"("endpointId", "createdAt");

-- CreateIndex
CREATE INDEX "EndpointMdmLink_customerId_current_match_idx" ON "EndpointMdmLink"("customerId", "current", "match");

-- CreateIndex
CREATE INDEX "EndpointMdmLink_mobileDeviceId_idx" ON "EndpointMdmLink"("mobileDeviceId");

-- AddForeignKey
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- One current row per computer.
CREATE UNIQUE INDEX "EndpointMdmLink_one_current" ON "EndpointMdmLink"("endpointId") WHERE "current";

-- The identifiers, in shape. A GUID is stored lower-case.
ALTER TABLE "EndpointInventory" ADD CONSTRAINT "EndpointInventory_entraDeviceId_check" CHECK ("entraDeviceId" IS NULL OR "entraDeviceId" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');
ALTER TABLE "EndpointInventory" ADD CONSTRAINT "EndpointInventory_mdmEnrollmentId_check" CHECK ("mdmEnrollmentId" IS NULL OR "mdmEnrollmentId" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');
ALTER TABLE "EndpointInventory" ADD CONSTRAINT "EndpointInventory_mdmDeviceId_check" CHECK ("mdmDeviceId" IS NULL OR "mdmDeviceId" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');
ALTER TABLE "EndpointInventory" ADD CONSTRAINT "EndpointInventory_entraJoinType_check" CHECK ("entraJoinType" IS NULL OR "entraJoinType" IN ('azure_ad', 'hybrid', 'workplace', 'none', 'unknown'));
ALTER TABLE "EndpointInventory" ADD CONSTRAINT "EndpointInventory_mdmEnrollmentState_check" CHECK ("mdmEnrollmentState" IS NULL OR "mdmEnrollmentState" IN ('enrolled', 'not_enrolled', 'unknown'));
ALTER TABLE "EndpointInventory" ADD CONSTRAINT "EndpointInventory_mdmProvider_check" CHECK ("mdmProvider" IS NULL OR "mdmProvider" ~ '^[A-Za-z0-9 ._-]{1,64}$');

-- The decision's closed words.
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_match_check" CHECK ("match" IN ('exact', 'ambiguous', 'none'));
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_matchedBy_check" CHECK ("matchedBy" IS NULL OR "matchedBy" IN ('entra_device_id', 'mdm_device_id', 'serial', 'manual'));
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_reason_check" CHECK ("reason" IN ('no_customer', 'no_identifier', 'no_device', 'several_devices', 'several_computers', 'identifier', 'serial', 'confirmed', 'dismissed'));
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_review_check" CHECK ("review" IS NULL OR "review" IN ('pending', 'confirmed', 'dismissed'));
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_endedReason_check" CHECK ("endedReason" IS NULL OR "endedReason" IN ('rematched', 'reviewed', 'endpoint_retired', 'business_changed'));
-- An exact match names its device and how; anything else names none, but a dismissed or pending review keeps its candidates.
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_target_check" CHECK (("match" = 'exact') = ("mobileDeviceId" IS NOT NULL AND "matchedBy" IS NOT NULL));
-- A pending review is only ever on an ambiguous decision.
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_pending_check" CHECK ("review" IS DISTINCT FROM 'pending' OR "match" = 'ambiguous');
-- A current row has not ended; an ended one says when and why.
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_ended_check" CHECK ("current" = ("endedAt" IS NULL) AND ("endedAt" IS NULL) = ("endedReason" IS NULL));
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_serial_check" CHECK ("serial" IS NULL OR "serial" ~ '^[A-Z0-9-]{4,40}$');
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_candidates_check" CHECK (jsonb_typeof("candidates") = 'array' AND jsonb_array_length("candidates") <= 10);
ALTER TABLE "EndpointMdmLink" ADD CONSTRAINT "EndpointMdmLink_competing_check" CHECK ("competingEndpoints" BETWEEN 0 AND 100000);

-- History: the current row may be ended, or its evaluatedAt moved; nothing
-- else is ever updated, an ended row never changes, and no row is deleted
-- but by a cascade from its customer.
CREATE FUNCTION "endpoint_mdm_link_history"() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF pg_trigger_depth() <= 1 THEN
      RAISE EXCEPTION 'MDM_LINK_HISTORY: correlation rows are deleted only with their customer' USING ERRCODE = 'P0001';
    END IF;
    RETURN OLD;
  END IF;
  IF OLD."current" AND (to_jsonb(NEW) - 'current' - 'endedAt' - 'endedReason' - 'evaluatedAt') = (to_jsonb(OLD) - 'current' - 'endedAt' - 'endedReason' - 'evaluatedAt') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'MDM_LINK_HISTORY: a correlation row is only ended, never changed' USING ERRCODE = 'P0001';
END;
$$;
CREATE TRIGGER "EndpointMdmLink_history" BEFORE UPDATE OR DELETE ON "EndpointMdmLink" FOR EACH ROW EXECUTE FUNCTION "endpoint_mdm_link_history"();

-- One business: a row's customer is its computer's customer when written
-- (a computer that later moves ends its row with business_changed).
CREATE FUNCTION "endpoint_mdm_link_scope"() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  ep_customer TEXT;
  dev_customer TEXT;
BEGIN
  SELECT "customerId" INTO ep_customer FROM "Endpoint" WHERE "id" = NEW."endpointId";
  IF ep_customer IS DISTINCT FROM NEW."customerId" THEN
    RAISE EXCEPTION 'MDM_LINK_SCOPE: the computer is not in this customer' USING ERRCODE = 'P0001';
  END IF;
  IF NEW."mobileDeviceId" IS NOT NULL THEN
    SELECT "customerId" INTO dev_customer FROM "MobileDevice" WHERE "id" = NEW."mobileDeviceId";
    IF dev_customer IS DISTINCT FROM NEW."customerId" THEN
      RAISE EXCEPTION 'MDM_LINK_SCOPE: the MDM device is not in this customer' USING ERRCODE = 'P0001';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER "EndpointMdmLink_scope" BEFORE INSERT ON "EndpointMdmLink" FOR EACH ROW EXECUTE FUNCTION "endpoint_mdm_link_scope"();

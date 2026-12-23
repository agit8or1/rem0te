-- 0.274 (§277, K4): Agit8or Connect rem0te-clientst0r/1 (alerts and device
-- health out, ClientSt0r ticket status in) and the controlled migration path
-- from ticket-rmm-v1. Additive: three tables and one audit action. No
-- backfill, no UPDATE, no DELETE of existing rows; ticket-rmm-v1's tables are
-- not touched. One index on K2's ConnectSyncSource (objectId, profile, schema):
-- every alert event asks whether that alert went over Connect.
--
-- Enforced here, not only in code:
--   - an alert route is a business's own, of its operator tenant, and the only
--     route a row can hold is `connect` (no row is ticket-rmm-v1, the default);
--   - a ticket link's connection and business belong to its operator tenant,
--     and the alert it is correlated with (when there is one) is an alert of
--     that very business; one link per (connection, business, incident);
--   - a health observation's business belongs to its operator tenant, and its
--     state is one of the three the contract knows.
-- Nothing here can change an alert's state or an endpoint: a ticket link is a
-- view of the hub's ticket, never a decision about the alert.

-- AlterEnum
ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_ALERT_ROUTE';

-- CreateTable
CREATE TABLE "ConnectAlertRoute" (
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "route" TEXT NOT NULL,
    "connectionId" TEXT,
    "switchedById" TEXT NOT NULL,
    "switchedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectAlertRoute_pkey" PRIMARY KEY ("customerId")
);

-- CreateTable
CREATE TABLE "ConnectTicketLink" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "incidentId" TEXT NOT NULL,
    "alertId" TEXT,
    "endpointId" TEXT,
    "ticketId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "observedAt" TIMESTAMP(3) NOT NULL,
    "revision" BIGINT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectTicketLink_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectHealthObservation" (
    "endpointId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "since" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ConnectHealthObservation_pkey" PRIMARY KEY ("endpointId")
);

-- CreateIndex
CREATE INDEX "ConnectAlertRoute_tenantId_idx" ON "ConnectAlertRoute"("tenantId");

-- CreateIndex
CREATE INDEX "ConnectTicketLink_tenantId_customerId_updatedAt_idx" ON "ConnectTicketLink"("tenantId", "customerId", "updatedAt");

-- CreateIndex
CREATE INDEX "ConnectTicketLink_alertId_idx" ON "ConnectTicketLink"("alertId");

-- CreateIndex
CREATE INDEX "ConnectTicketLink_endpointId_idx" ON "ConnectTicketLink"("endpointId");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectTicketLink_connectionId_customerId_incidentId_key" ON "ConnectTicketLink"("connectionId", "customerId", "incidentId");

-- CreateIndex
CREATE INDEX "ConnectSyncSource_objectId_profile_schema_idx" ON "ConnectSyncSource"("objectId", "profile", "schema");

-- CreateIndex
CREATE INDEX "ConnectHealthObservation_tenantId_customerId_idx" ON "ConnectHealthObservation"("tenantId", "customerId");

-- AddForeignKey
ALTER TABLE "ConnectAlertRoute" ADD CONSTRAINT "ConnectAlertRoute_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectTicketLink" ADD CONSTRAINT "ConnectTicketLink_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectTicketLink" ADD CONSTRAINT "ConnectTicketLink_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectTicketLink" ADD CONSTRAINT "ConnectTicketLink_alertId_fkey" FOREIGN KEY ("alertId") REFERENCES "MonitorAlert"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectHealthObservation" ADD CONSTRAINT "ConnectHealthObservation_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Domain rules
ALTER TABLE "ConnectAlertRoute" ADD CONSTRAINT "ConnectAlertRoute_route_check" CHECK ("route" = 'connect');
ALTER TABLE "ConnectTicketLink" ADD CONSTRAINT "ConnectTicketLink_state_check" CHECK ("state" IN ('open', 'acknowledged', 'resolved', 'closed'));
ALTER TABLE "ConnectHealthObservation" ADD CONSTRAINT "ConnectHealthObservation_state_check" CHECK ("state" IN ('online', 'offline', 'unknown'));

-- Tenant ownership (the 0219 functions)
CREATE TRIGGER connect_alert_route_tenant BEFORE INSERT OR UPDATE ON "ConnectAlertRoute" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();
CREATE TRIGGER connect_ticket_link_tenant BEFORE INSERT OR UPDATE ON "ConnectTicketLink" FOR EACH ROW EXECUTE FUNCTION connect_sync_tenant_consistent();
CREATE TRIGGER connect_ticket_link_customer BEFORE INSERT OR UPDATE ON "ConnectTicketLink" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();
CREATE TRIGGER connect_health_observation_tenant BEFORE INSERT OR UPDATE ON "ConnectHealthObservation" FOR EACH ROW EXECUTE FUNCTION connect_sync_customer_tenant();

-- A ticket is correlated only with an alert of the business its grant names.
CREATE FUNCTION connect_ticket_link_alert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."alertId" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM "MonitorAlert" WHERE "id" = NEW."alertId" AND "customerId" = NEW."customerId") THEN
    RAISE EXCEPTION 'a ticket link names an alert of another business' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER connect_ticket_link_alert BEFORE INSERT OR UPDATE ON "ConnectTicketLink" FOR EACH ROW EXECUTE FUNCTION connect_ticket_link_alert();

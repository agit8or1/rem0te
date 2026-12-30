-- 0.286 (§293; rep.services-rollup, dm.device-class-suggest, mon.netmon-dependencies,
-- dm.network-facts): local feeds for ClientSt0r's 19-feature programme (features 6, 12,
-- 13, 14, 19). Additive: one column, two tables, two triggers. No backfill, no UPDATE,
-- no DELETE of existing rows. Nothing here is sent to a peer.
--
-- A network monitor may name the site the device it checks sits at, and the
-- computers that reach the network through it. Both stay inside the monitor's
-- customer: the triggers refuse a site or a dependent of another customer, so a
-- monitor can never group a different customer's alerts.
--
-- EndpointNetworkFact is derived from the inventory pass a computer already
-- sends (EndpointInventory.networks). It is written by the API, never by a scan
-- or a discovery: rem0te does no network discovery (§293).

-- AlterTable
ALTER TABLE "NetworkMonitor" ADD COLUMN     "siteId" TEXT;

-- CreateTable
CREATE TABLE "NetworkMonitorDependent" (
    "monitorId" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "NetworkMonitorDependent_pkey" PRIMARY KEY ("monitorId","endpointId")
);

-- CreateTable
CREATE TABLE "EndpointNetworkFact" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "customerId" TEXT,
    "factKey" TEXT NOT NULL,
    "adapterName" TEXT NOT NULL,
    "mac" TEXT,
    "ipv4" TEXT,
    "prefixLength" INTEGER,
    "subnet" TEXT,
    "gateway" TEXT,
    "dhcp" BOOLEAN,
    "networkKey" TEXT,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "EndpointNetworkFact_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "NetworkMonitorDependent_endpointId_idx" ON "NetworkMonitorDependent"("endpointId");

-- CreateIndex
CREATE INDEX "EndpointNetworkFact_customerId_networkKey_idx" ON "EndpointNetworkFact"("customerId", "networkKey");

-- CreateIndex
CREATE UNIQUE INDEX "EndpointNetworkFact_endpointId_factKey_key" ON "EndpointNetworkFact"("endpointId", "factKey");

-- AddForeignKey
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_siteId_fkey" FOREIGN KEY ("siteId") REFERENCES "Site"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NetworkMonitorDependent" ADD CONSTRAINT "NetworkMonitorDependent_monitorId_fkey" FOREIGN KEY ("monitorId") REFERENCES "NetworkMonitor"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NetworkMonitorDependent" ADD CONSTRAINT "NetworkMonitorDependent_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EndpointNetworkFact" ADD CONSTRAINT "EndpointNetworkFact_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- The site a monitor names is one of its customer's sites.
CREATE OR REPLACE FUNCTION network_monitor_site_same_customer() RETURNS trigger AS $$
BEGIN
  IF NEW."siteId" IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM "Site" s WHERE s.id = NEW."siteId" AND s."customerId" = NEW."customerId"
  ) THEN
    RAISE EXCEPTION 'network monitor site must belong to the monitor''s customer' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
CREATE TRIGGER network_monitor_site_same_customer BEFORE INSERT OR UPDATE OF "siteId", "customerId" ON "NetworkMonitor"
  FOR EACH ROW EXECUTE FUNCTION network_monitor_site_same_customer();

-- A dependent is a computer of the monitor's customer, and says so.
CREATE OR REPLACE FUNCTION network_monitor_dependent_same_customer() RETURNS trigger AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM "NetworkMonitor" m JOIN "Endpoint" e ON e.id = NEW."endpointId"
    WHERE m.id = NEW."monitorId" AND m."customerId" = NEW."customerId" AND e."customerId" = NEW."customerId"
  ) THEN
    RAISE EXCEPTION 'network monitor dependent must be a computer of the monitor''s customer' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
CREATE TRIGGER network_monitor_dependent_same_customer BEFORE INSERT OR UPDATE ON "NetworkMonitorDependent"
  FOR EACH ROW EXECUTE FUNCTION network_monitor_dependent_same_customer();

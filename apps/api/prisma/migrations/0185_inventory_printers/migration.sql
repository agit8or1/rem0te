-- 0.240 (dm.printer-inventory): the print queues a computer's inventory pass
-- reports, configuration only (name, driver, port, shared, default, network
-- or local, status). No job, document or owner is collected or kept.
-- Additive: two nullable columns. Null means never reported, which is how an
-- agent older than 0.240 stays "unknown" rather than "no printers".
ALTER TABLE "EndpointInventory" ADD COLUMN "printers" JSONB;
ALTER TABLE "EndpointInventory" ADD COLUMN "printersCollectedAt" TIMESTAMP(3);

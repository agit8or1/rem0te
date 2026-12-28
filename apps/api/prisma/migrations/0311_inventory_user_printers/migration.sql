-- 0.311 (dm.printer-inventory-per-user, §236 changed at the owner's decision
-- of 2026-12-28): each signed-in account's own printer connections and
-- default, read by the SYSTEM inventory from loaded user hives
-- (user-printers.ts sanitizeUserPrinters keeps exactly its fields:
-- configuration only, never a job, document, credential or password).
-- Null: never reported. Taken with printersCollectedAt.
ALTER TABLE "EndpointInventory" ADD COLUMN "userPrinters" JSONB;

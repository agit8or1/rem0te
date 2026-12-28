-- 0.311 (sec.application-control-inventory-rules, §315): the Authenticode
-- signer and hashes of installed programs' main executables, from the Windows
-- inventory pass (program-signers.ts sanitizeProgramSigners keeps exactly its
-- fields). Null: never reported. Collected separately from collectedAt
-- because a pass whose bounded read sent nothing leaves the previous list.
ALTER TABLE "EndpointInventory" ADD COLUMN "programSigners" JSONB;
ALTER TABLE "EndpointInventory" ADD COLUMN "programSignersCollectedAt" TIMESTAMP(3);

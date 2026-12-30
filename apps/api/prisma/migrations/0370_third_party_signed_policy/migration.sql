-- 0.317 (§328, pm.third-party-signed-policy; the owner's decisions of
-- 2026-12-28 and 2026-12-29): a customer's curated third-party update policy,
-- approved once on the approval signer. The portal keeps each revision it
-- proposed and mirrors the signer's status; the signer holds the document,
-- its approvals and the ledger of plans it signed under it.
CREATE TABLE "ThirdPartySignedPolicy" (
    "id" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "tenantId" TEXT,
    "revision" INTEGER NOT NULL,
    "digest" TEXT NOT NULL,
    "doc" JSONB NOT NULL,
    "status" TEXT NOT NULL,
    "direct" BOOLEAN NOT NULL DEFAULT false,
    "approvalUrl" TEXT NOT NULL,
    "message" TEXT,
    "checkedAt" TIMESTAMP(3),
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),
    "revokedById" TEXT,
    "revokeReason" TEXT,
    CONSTRAINT "ThirdPartySignedPolicy_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ThirdPartySignedPolicy_id_check" CHECK ("id" ~ '^[a-f0-9]{32}$'),
    CONSTRAINT "ThirdPartySignedPolicy_digest_check" CHECK ("digest" ~ '^[a-f0-9]{64}$'),
    CONSTRAINT "ThirdPartySignedPolicy_revision_check" CHECK ("revision" >= 1),
    CONSTRAINT "ThirdPartySignedPolicy_status_check" CHECK ("status" IN ('AWAITING_APPROVAL', 'ACTIVE', 'REJECTED', 'REVOKED', 'EXPIRED'))
);
CREATE UNIQUE INDEX "ThirdPartySignedPolicy_customerId_revision_key" ON "ThirdPartySignedPolicy"("customerId", "revision");
CREATE INDEX "ThirdPartySignedPolicy_customerId_createdAt_idx" ON "ThirdPartySignedPolicy"("customerId", "createdAt");
ALTER TABLE "ThirdPartySignedPolicy" ADD CONSTRAINT "ThirdPartySignedPolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_SIGNED_POLICY_PROPOSED';
ALTER TYPE "ActivityAction" ADD VALUE 'THIRD_PARTY_SIGNED_POLICY_REVOKED';

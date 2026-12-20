-- 0.241 (§237, ra.support-invitations): single-use, expiring support
-- invitations. A technician makes a link for one person at one customer;
-- the person opens it, runs the preconfigured RustDesk client and sends back
-- the ID it shows; the technician connects through Quick Connect and the
-- person accepts on their own screen. Additive: one enum, one table, six
-- audit actions. Only the token's SHA-256 is stored.

-- CreateEnum
CREATE TYPE "SupportInvitationStatus" AS ENUM ('CREATED', 'OPENED', 'USED', 'EXPIRED', 'REVOKED');

-- AlterEnum
ALTER TYPE "ActivityAction" ADD VALUE 'SUPPORT_INVITATION_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE 'SUPPORT_INVITATION_OPENED';
ALTER TYPE "ActivityAction" ADD VALUE 'SUPPORT_INVITATION_USED';
ALTER TYPE "ActivityAction" ADD VALUE 'SUPPORT_INVITATION_REVOKED';
ALTER TYPE "ActivityAction" ADD VALUE 'SUPPORT_INVITATION_EXPIRED';
ALTER TYPE "ActivityAction" ADD VALUE 'SUPPORT_INVITATION_REFUSED';

-- CreateTable
CREATE TABLE "SupportInvitation" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "customerId" TEXT NOT NULL,
    "createdById" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "status" "SupportInvitationStatus" NOT NULL DEFAULT 'CREATED',
    "contactName" TEXT,
    "note" TEXT,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "openedAt" TIMESTAMP(3),
    "usedAt" TIMESTAMP(3),
    "rustdeskId" TEXT,
    "revokedAt" TIMESTAMP(3),
    "revokedById" TEXT,
    "expiredAt" TIMESTAMP(3),
    "sessionId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SupportInvitation_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "SupportInvitation_tokenHash_key" ON "SupportInvitation"("tokenHash");

-- CreateIndex
CREATE INDEX "SupportInvitation_customerId_createdAt_idx" ON "SupportInvitation"("customerId", "createdAt");

-- CreateIndex
CREATE INDEX "SupportInvitation_status_expiresAt_idx" ON "SupportInvitation"("status", "expiresAt");

-- AddForeignKey
ALTER TABLE "SupportInvitation" ADD CONSTRAINT "SupportInvitation_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportInvitation" ADD CONSTRAINT "SupportInvitation_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportInvitation" ADD CONSTRAINT "SupportInvitation_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- The database holds the same limits as the service: a SHA-256 in lower-case
-- hex, never a token; and an expiry no later than two hours after creation.
ALTER TABLE "SupportInvitation"
  ADD CONSTRAINT "SupportInvitation_token_digest" CHECK ("tokenHash" ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT "SupportInvitation_expiry_max" CHECK ("expiresAt" > "createdAt" AND "expiresAt" <= "createdAt" + INTERVAL '120 minutes');

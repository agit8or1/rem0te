-- 0.271 (§274, K1): the Agit8or Connect host. Additive: ten new tables and
-- four audit actions. No backfill, no UPDATE, no DELETE; nothing here is used
-- while AGIT8OR_CONNECT is not 'on'. ConnectKey."privateKey" holds only the
-- a8ck1 AES-256-GCM envelope sealed under CONNECT_MASTER_KEY (api.env), with
-- associated data bound to the row; the master key is never in this database.
-- ConnectPairingInvite keeps only the peppered HMAC of a code and
-- ConnectQcGrant only the SHA-256 of one. ConnectReplay's primary key is the
-- single-use check.

ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_PAIRING';
ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_CONNECTION_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_CREDENTIAL';
ALTER TYPE "ActivityAction" ADD VALUE 'CONNECT_EVENT_RECEIVED';

-- CreateTable
CREATE TABLE "ConnectInstallation" (
    "id" TEXT NOT NULL,
    "installationId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectInstallation_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectConnection" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "role" TEXT NOT NULL,
    "flow" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "health" TEXT,
    "remoteInstallationId" TEXT,
    "remoteAppType" TEXT,
    "remoteDisplayName" TEXT,
    "remoteAppVersion" TEXT,
    "remoteBase" TEXT,
    "discoveryUrl" TEXT,
    "remoteEndpoints" JSONB,
    "remoteConnectionId" TEXT,
    "remoteKeys" JSONB,
    "remoteKeysFetchedAt" TIMESTAMP(3),
    "protocolVersion" TEXT,
    "revision" TEXT,
    "remoteExtensions" JSONB,
    "negotiatedExtensions" JSONB NOT NULL DEFAULT '{}',
    "compatibility" JSONB,
    "remoteCapabilities" JSONB,
    "inboundScopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "outboundScopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "requestedScopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "peerRequestedScopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "peerEgress" JSONB,
    "pairingRequestId" TEXT,
    "pairingRequestJti" TEXT,
    "transcriptHash" TEXT,
    "sas" TEXT,
    "identityVerifiedAt" TIMESTAMP(3),
    "sasConfirmedAt" TIMESTAMP(3),
    "sasConfirmedById" TEXT,
    "localApprovedAt" TIMESTAMP(3),
    "localApprovedById" TEXT,
    "remoteApprovedAt" TIMESTAMP(3),
    "hostConfirmedAt" TIMESTAMP(3),
    "hostConfirmedById" TEXT,
    "tokensNotBefore" TIMESTAMP(3),
    "lastSuccessAt" TIMESTAMP(3),
    "lastInboundAt" TIMESTAMP(3),
    "lastErrorCode" TEXT,
    "lastErrorAt" TIMESTAMP(3),
    "lastTest" JSONB,
    "certificate" JSONB,
    "warnings" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "securityEvidence" JSONB,
    "pausedAt" TIMESTAMP(3),
    "pausedById" TEXT,
    "revokedAt" TIMESTAMP(3),
    "revokedById" TEXT,
    "revokeReason" TEXT,
    "rotationDays" INTEGER NOT NULL DEFAULT 90,
    "nextRotationAt" TIMESTAMP(3),
    "createdById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "ConnectConnection_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectKey" (
    "id" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "kid" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "publicJwk" JSONB NOT NULL,
    "privateKey" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "activatedAt" TIMESTAMP(3),
    "retiringUntil" TIMESTAMP(3),
    "retiredAt" TIMESTAMP(3),

    CONSTRAINT "ConnectKey_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectDestination" (
    "connectionId" TEXT NOT NULL,
    "record" JSONB NOT NULL,
    "digest" TEXT NOT NULL,
    "version" INTEGER NOT NULL DEFAULT 1,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ConnectDestination_pkey" PRIMARY KEY ("connectionId")
);

-- CreateTable
CREATE TABLE "ConnectSourceRule" (
    "id" TEXT NOT NULL,
    "connectionId" TEXT,
    "inviteId" TEXT,
    "net" TEXT NOT NULL,
    "purpose" TEXT NOT NULL,
    "private" BOOLEAN NOT NULL DEFAULT false,
    "expiresAt" TIMESTAMP(3),
    "createdById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectSourceRule_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectPairingInvite" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "codeHash" TEXT NOT NULL,
    "peerEgress" JSONB NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "failures" INTEGER NOT NULL DEFAULT 0,
    "usedAt" TIMESTAMP(3),
    "burnedAt" TIMESTAMP(3),
    "connectionId" TEXT,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectPairingInvite_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectPairingRequest" (
    "id" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "requestJti" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "resultJws" TEXT,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "decidedAt" TIMESTAMP(3),

    CONSTRAINT "ConnectPairingRequest_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectQcAttempt" (
    "connectionId" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "stateHash" TEXT NOT NULL,
    "pkceVerifier" TEXT NOT NULL,
    "invitationJws" TEXT NOT NULL,
    "authorizeUrl" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "deadline" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectQcAttempt_pkey" PRIMARY KEY ("connectionId")
);

-- CreateTable
CREATE TABLE "ConnectQcGrant" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT NOT NULL,
    "connectionId" TEXT NOT NULL,
    "invitationJti" TEXT NOT NULL,
    "invitationJws" TEXT NOT NULL,
    "invitationJwk" JSONB NOT NULL,
    "codeSha256" TEXT NOT NULL,
    "codeExpiresAt" TIMESTAMP(3) NOT NULL,
    "acceptJws" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "observedSource" TEXT,
    "reviewerId" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectQcGrant_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ConnectReplay" (
    "namespace" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ConnectReplay_pkey" PRIMARY KEY ("namespace","key")
);

-- CreateTable
CREATE TABLE "ConnectInboundEvent" (
    "connectionId" TEXT NOT NULL,
    "eventId" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "status" TEXT NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ConnectInboundEvent_pkey" PRIMARY KEY ("connectionId","eventId")
);

-- CreateIndex
CREATE UNIQUE INDEX "ConnectInstallation_installationId_key" ON "ConnectInstallation"("installationId");

-- CreateIndex
CREATE INDEX "ConnectConnection_tenantId_idx" ON "ConnectConnection"("tenantId");

-- CreateIndex
CREATE INDEX "ConnectConnection_remoteInstallationId_idx" ON "ConnectConnection"("remoteInstallationId");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectConnection_tenantId_name_key" ON "ConnectConnection"("tenantId", "name");

-- CreateIndex
CREATE INDEX "ConnectKey_connectionId_state_idx" ON "ConnectKey"("connectionId", "state");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectKey_connectionId_kid_key" ON "ConnectKey"("connectionId", "kid");

-- CreateIndex
CREATE INDEX "ConnectSourceRule_connectionId_idx" ON "ConnectSourceRule"("connectionId");

-- CreateIndex
CREATE INDEX "ConnectSourceRule_inviteId_idx" ON "ConnectSourceRule"("inviteId");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectPairingInvite_codeHash_key" ON "ConnectPairingInvite"("codeHash");

-- CreateIndex
CREATE INDEX "ConnectPairingInvite_tenantId_idx" ON "ConnectPairingInvite"("tenantId");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectPairingRequest_connectionId_key" ON "ConnectPairingRequest"("connectionId");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectQcAttempt_stateHash_key" ON "ConnectQcAttempt"("stateHash");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectQcGrant_connectionId_key" ON "ConnectQcGrant"("connectionId");

-- CreateIndex
CREATE UNIQUE INDEX "ConnectQcGrant_codeSha256_key" ON "ConnectQcGrant"("codeSha256");

-- CreateIndex
CREATE INDEX "ConnectReplay_expiresAt_idx" ON "ConnectReplay"("expiresAt");

-- AddForeignKey
ALTER TABLE "ConnectConnection" ADD CONSTRAINT "ConnectConnection_tenantId_fkey" FOREIGN KEY ("tenantId") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectKey" ADD CONSTRAINT "ConnectKey_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectDestination" ADD CONSTRAINT "ConnectDestination_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectSourceRule" ADD CONSTRAINT "ConnectSourceRule_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ConnectInboundEvent" ADD CONSTRAINT "ConnectInboundEvent_connectionId_fkey" FOREIGN KEY ("connectionId") REFERENCES "ConnectConnection"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- The states, roles, flows and purposes the code knows; anything else is refused by the database too.
ALTER TABLE "ConnectConnection" ADD CONSTRAINT "ConnectConnection_state_check" CHECK ("state" IN ('pending_pairing', 'awaiting_remote_approval', 'awaiting_local_approval', 'testing', 'active', 'suspended', 'security_blocked', 'revoked', 'failed'));
ALTER TABLE "ConnectConnection" ADD CONSTRAINT "ConnectConnection_role_check" CHECK ("role" IN ('initiator', 'responder'));
ALTER TABLE "ConnectConnection" ADD CONSTRAINT "ConnectConnection_flow_check" CHECK ("flow" IN ('code', 'qc-bootstrap/1'));
ALTER TABLE "ConnectKey" ADD CONSTRAINT "ConnectKey_state_check" CHECK ("state" IN ('staged', 'active', 'retiring', 'retired', 'failed'));
ALTER TABLE "ConnectKey" ADD CONSTRAINT "ConnectKey_private_envelope_check" CHECK ("privateKey" IS NULL OR "privateKey" LIKE 'a8ck1.%');
ALTER TABLE "ConnectKey" ADD CONSTRAINT "ConnectKey_wiped_check" CHECK ("state" NOT IN ('retired', 'failed') OR "privateKey" IS NULL);
ALTER TABLE "ConnectSourceRule" ADD CONSTRAINT "ConnectSourceRule_purpose_check" CHECK ("purpose" IN ('pairing', 'normal'));
ALTER TABLE "ConnectSourceRule" ADD CONSTRAINT "ConnectSourceRule_pairing_expires_check" CHECK ("purpose" <> 'pairing' OR "expiresAt" IS NOT NULL);

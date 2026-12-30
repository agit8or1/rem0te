-- 0.270 (§273, mon.snmp-network): basic network monitors. A customer's
-- ICMP ping, TCP port, HTTP(S) and SNMP v2c/v3 GET monitors, probed by the
-- server or (TCP only) by one of the customer's agents through the read-only
-- tcp_port diagnostic; the server probe allowlist of private and loopback
-- ranges; and the link from a staged tcp_port run to its monitor. Additive:
-- two enums, two tables, one nullable column, four audit actions. No
-- backfill, no UPDATE, no DELETE.
-- CreateEnum
CREATE TYPE "NetworkMonitorKind" AS ENUM ('PING', 'TCP', 'HTTP', 'SNMP');

-- CreateEnum
CREATE TYPE "NetworkProbeSource" AS ENUM ('SERVER', 'AGENT');

-- AlterEnum

ALTER TYPE "ActivityAction" ADD VALUE 'NETWORK_MONITOR_CREATED';
ALTER TYPE "ActivityAction" ADD VALUE 'NETWORK_MONITOR_UPDATED';
ALTER TYPE "ActivityAction" ADD VALUE 'NETWORK_MONITOR_DELETED';
ALTER TYPE "ActivityAction" ADD VALUE 'NETWORK_PROBE_ALLOWLIST_CHANGED';

-- AlterTable
ALTER TABLE "DiagnosticRun" ADD COLUMN     "networkMonitorId" TEXT;

-- CreateTable
CREATE TABLE "NetworkMonitor" (
    "id" TEXT NOT NULL,
    "tenantId" TEXT,
    "customerId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "kind" "NetworkMonitorKind" NOT NULL,
    "probe" "NetworkProbeSource" NOT NULL DEFAULT 'SERVER',
    "agentEndpointId" TEXT,
    "host" TEXT NOT NULL,
    "port" INTEGER,
    "params" JSONB NOT NULL,
    "secretEnc" TEXT,
    "intervalSeconds" INTEGER NOT NULL DEFAULT 300,
    "timeoutMs" INTEGER NOT NULL DEFAULT 5000,
    "failuresBeforeAlert" INTEGER NOT NULL DEFAULT 3,
    "severity" "AlertSeverity" NOT NULL DEFAULT 'WARNING',
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "probeOwnerId" TEXT NOT NULL,
    "createdById" TEXT NOT NULL,
    "updatedById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    "lastStatus" TEXT,
    "lastReason" TEXT,
    "lastCheckedAt" TIMESTAMP(3),
    "lastLatencyMs" INTEGER,
    "lastDetail" JSONB,
    "consecutiveFailures" INTEGER NOT NULL DEFAULT 0,
    "consecutiveOk" INTEGER NOT NULL DEFAULT 0,
    "nextRunAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "pendingRunId" TEXT,

    CONSTRAINT "NetworkMonitor_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "NetworkProbeSettings" (
    "id" TEXT NOT NULL DEFAULT 'global',
    "allowCidrs" TEXT[],
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "NetworkProbeSettings_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "NetworkMonitor_enabled_nextRunAt_idx" ON "NetworkMonitor"("enabled", "nextRunAt");

-- CreateIndex
CREATE INDEX "NetworkMonitor_agentEndpointId_idx" ON "NetworkMonitor"("agentEndpointId");

-- CreateIndex
CREATE UNIQUE INDEX "NetworkMonitor_customerId_name_key" ON "NetworkMonitor"("customerId", "name");

-- CreateIndex
CREATE INDEX "DiagnosticRun_networkMonitorId_requestedAt_idx" ON "DiagnosticRun"("networkMonitorId", "requestedAt");

-- AddForeignKey
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_agentEndpointId_fkey" FOREIGN KEY ("agentEndpointId") REFERENCES "Endpoint"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- The database's half of network-monitor.ts's rules (§273): an agent probes
-- TCP only; secrets belong to SNMP only; bounded intervals, timeouts and
-- counts; a host is never empty or longer than a DNS name. An agent monitor
-- whose computer was deleted keeps its row (agentEndpointId set null) and
-- reports unknown until someone picks another computer.
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_agent_tcp_only" CHECK ("probe" = 'SERVER' OR "kind" = 'TCP');
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_server_no_agent" CHECK ("probe" = 'AGENT' OR "agentEndpointId" IS NULL);
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_secret_snmp_only" CHECK ("secretEnc" IS NULL OR "kind" = 'SNMP');
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_bounds" CHECK (
    "intervalSeconds" BETWEEN 30 AND 86400 AND "timeoutMs" BETWEEN 500 AND 10000
    AND "failuresBeforeAlert" BETWEEN 1 AND 10 AND ("port" IS NULL OR "port" BETWEEN 1 AND 65535)
    AND char_length("host") BETWEEN 1 AND 253 AND char_length("name") BETWEEN 1 AND 100
);
ALTER TABLE "NetworkMonitor" ADD CONSTRAINT "NetworkMonitor_status" CHECK ("lastStatus" IS NULL OR "lastStatus" IN ('up', 'down', 'unknown'));

-- A run staged for a network monitor is a tcp_port run with a requester (the
-- person who last saved the monitor), so the heartbeat re-authorizes it like
-- any other run (§50): never an automatic, requester-less one.
ALTER TABLE "DiagnosticRun" ADD CONSTRAINT "DiagnosticRun_network_monitor_tcp" CHECK ("networkMonitorId" IS NULL OR ("key" = 'tcp_port' AND "requestedById" IS NOT NULL));

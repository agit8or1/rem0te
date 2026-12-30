-- 0.263 (§266, in.ai-local, in.ai-ollama, in.ai-customer-policy): local AI
-- on endpoints a Platform Admin lists, an Ollama provider, and AI on or off
-- per customer. Additive: one column whose default keeps every customer as
-- it was (AI follows the provider setting), two tables, five audit actions,
-- and the provider CHECKs widened by exactly one value. No backfill, no
-- UPDATE, no DELETE.
ALTER TYPE "ActivityAction" ADD VALUE 'AI_LOCAL_ENDPOINT_ADDED';
ALTER TYPE "ActivityAction" ADD VALUE 'AI_LOCAL_ENDPOINT_REMOVED';
ALTER TYPE "ActivityAction" ADD VALUE 'AI_CUSTOMER_DEFAULT_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'AI_CUSTOMER_POLICY_CHANGED';
ALTER TYPE "ActivityAction" ADD VALUE 'AI_REFUSED';

ALTER TABLE "AiSettings" ADD COLUMN "customerDefault" BOOLEAN NOT NULL DEFAULT true;

-- Ollama takes a base URL like an OpenAI-compatible service; the two fixed
-- providers still never do.
ALTER TABLE "AiSettings" DROP CONSTRAINT "AiSettings_provider";
ALTER TABLE "AiSettings" ADD CONSTRAINT "AiSettings_provider" CHECK ("provider" IN ('anthropic', 'openai', 'openai_compatible', 'ollama'));
ALTER TABLE "AiSettings" DROP CONSTRAINT "AiSettings_base_url";
ALTER TABLE "AiSettings" ADD CONSTRAINT "AiSettings_base_url" CHECK (("provider" IN ('openai_compatible', 'ollama')) = ("baseUrl" IS NOT NULL));

CREATE TABLE "AiLocalEndpoint" (
    "id" TEXT NOT NULL,
    "scheme" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "port" INTEGER NOT NULL,
    "addresses" TEXT[],
    "label" TEXT NOT NULL,
    "createdById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "AiLocalEndpoint_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "AiLocalEndpoint_scheme_host_port_key" ON "AiLocalEndpoint"("scheme", "host", "port");
-- The API decides what may be listed (ai/local-endpoints.ts); the database
-- still refuses a scheme other than http/https, a port out of range, an
-- empty address list, and the cloud metadata addresses by their text.
ALTER TABLE "AiLocalEndpoint" ADD CONSTRAINT "AiLocalEndpoint_scheme" CHECK ("scheme" IN ('http', 'https'));
ALTER TABLE "AiLocalEndpoint" ADD CONSTRAINT "AiLocalEndpoint_port" CHECK ("port" BETWEEN 1 AND 65535);
ALTER TABLE "AiLocalEndpoint" ADD CONSTRAINT "AiLocalEndpoint_addresses" CHECK (cardinality("addresses") BETWEEN 1 AND 8);
ALTER TABLE "AiLocalEndpoint" ADD CONSTRAINT "AiLocalEndpoint_not_metadata" CHECK (NOT ("host" = ANY (ARRAY['169.254.169.254', 'fd00:ec2::254', '0.0.0.0', '::']) OR "addresses" && ARRAY['169.254.169.254', 'fd00:ec2::254', '0.0.0.0', '::']));

CREATE TABLE "AiCustomerPolicy" (
    "customerId" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL,
    "updatedById" TEXT NOT NULL,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "AiCustomerPolicy_pkey" PRIMARY KEY ("customerId")
);
ALTER TABLE "AiCustomerPolicy" ADD CONSTRAINT "AiCustomerPolicy_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "Customer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

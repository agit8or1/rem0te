-- 0.147 (Warden): an optional NVD API key (sec.vuln-nvd-api-key, §139; the
-- rules in words: docs/vulnerabilities.md).
--
-- The key is sealed with secret-box (AES-256-GCM, purpose
-- rem0te-nvd-api-key-v1) by NvdKeyService, the table's only writer, and only
-- its last four characters are kept in the clear. There is at most one row,
-- the NVD's. Clearing the key deletes the row: nothing of it is kept.
--
-- The MDM enrolment read (sec.authority-enrolment-read) needs no column: it
-- is part of the security_baseline result, stored as before.
ALTER TYPE "ActivityAction" ADD VALUE IF NOT EXISTS 'VULN_FEED_KEY_CHANGED';

CREATE TABLE "VulnFeedKey" (
    "feed" TEXT NOT NULL,
    "sealed" TEXT NOT NULL,
    "last4" TEXT NOT NULL,
    "setById" TEXT,
    "setAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "VulnFeedKey_pkey" PRIMARY KEY ("feed"),
    CONSTRAINT "VulnFeedKey_feed_check" CHECK ("feed" = 'nvd'),
    CONSTRAINT "VulnFeedKey_sealed_check" CHECK ("sealed" ~ '^[0-9a-f]{24}:[0-9a-f]{32}:[0-9a-f]{32,128}$'),
    CONSTRAINT "VulnFeedKey_last4_check" CHECK ("last4" ~ '^[A-Za-z0-9-]{4}$')
);

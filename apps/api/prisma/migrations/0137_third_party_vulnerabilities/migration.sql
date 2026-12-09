-- 0.148 (Inkling): possible CVEs for third-party applications
-- (sec.vuln-third-party, §140; the rules in words: docs/vulnerabilities.md,
-- "Third-party applications").
--
-- A fifth vulnerability feed, `apps`: the NVD asked which CVEs list a
-- third-party product guessed from the computers' stored software
-- inventory. It is made OFF here, like every other feed (owner decision D2),
-- and only VulnFeedService.setEnabled switches it, a Platform Admin's, with
-- its own confirmation (security.appfeed).
--
-- What is kept is about products, never computers: the product asked
-- (vendor, product, numeric version), when, whether the answer was kept,
-- and the CVE ids the answer listed that were checked again against the
-- version. A computer's possible matches are computed on every read from
-- its own inventory and these rows; nothing here names a computer,
-- customer or hostname. VulnFeedService is the only writer.
ALTER TABLE "VulnFeedSetting" DROP CONSTRAINT "VulnFeedSetting_feed_check";
ALTER TABLE "VulnFeedSetting" ADD CONSTRAINT "VulnFeedSetting_feed_check" CHECK ("feed" IN ('kev', 'epss', 'nvd', 'msrc', 'apps'));
INSERT INTO "VulnFeedSetting" ("feed", "enabled") VALUES ('apps', false) ON CONFLICT ("feed") DO NOTHING;

CREATE TABLE "VulnAppQuery" (
    "key" TEXT NOT NULL,
    "vendor" TEXT NOT NULL,
    "product" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "ok" BOOLEAN NOT NULL,
    "total" INTEGER NOT NULL,
    "truncated" BOOLEAN NOT NULL,
    "fetchedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "VulnAppQuery_pkey" PRIMARY KEY ("key"),
    CONSTRAINT "VulnAppQuery_vendor_check" CHECK ("vendor" ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
    CONSTRAINT "VulnAppQuery_product_check" CHECK ("product" ~ '^[a-z0-9][a-z0-9_.-]{0,63}$'),
    CONSTRAINT "VulnAppQuery_version_check" CHECK ("version" ~ '^[0-9]{1,9}(\.[0-9]{1,9}){0,5}$'),
    CONSTRAINT "VulnAppQuery_key_check" CHECK ("key" = "vendor" || ':' || "product" || ':' || "version"),
    CONSTRAINT "VulnAppQuery_total_check" CHECK ("total" >= 0 AND ("ok" OR ("total" = 0 AND NOT "truncated")))
);
CREATE INDEX "VulnAppQuery_fetchedAt_idx" ON "VulnAppQuery"("fetchedAt");

CREATE TABLE "VulnAppMatch" (
    "key" TEXT NOT NULL,
    "cveId" TEXT NOT NULL,
    CONSTRAINT "VulnAppMatch_pkey" PRIMARY KEY ("key", "cveId"),
    CONSTRAINT "VulnAppMatch_cveId_check" CHECK ("cveId" ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    CONSTRAINT "VulnAppMatch_key_fkey" FOREIGN KEY ("key") REFERENCES "VulnAppQuery"("key") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "VulnAppMatch_cveId_idx" ON "VulnAppMatch"("cveId");

-- A refused answer keeps no match: only a kept answer's CVEs are possible matches.
CREATE OR REPLACE FUNCTION vuln_app_match_ok() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "VulnAppQuery" q WHERE q."key" = NEW."key" AND q."ok") THEN
    RAISE EXCEPTION 'a possible match needs a kept answer for its product' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER vuln_app_match_ok BEFORE INSERT OR UPDATE ON "VulnAppMatch" FOR EACH ROW EXECUTE FUNCTION vuln_app_match_ok();

-- 0.157: distribution advisories for Linux packages
-- (sec.vuln-third-party-backports, §149; the rules in words:
-- docs/vulnerabilities.md, "Fixed by the distribution").
--
-- A sixth vulnerability feed, `osv`: OSV.dev asked, for a Linux package
-- behind a third-party possible match (0.148), what the distribution's own
-- advisories say about the full installed version, so a fix the
-- distribution backported without changing the upstream version withdraws
-- the possible match. It is made OFF here, like every other feed (owner
-- decision D2), and only VulnFeedService.setEnabled switches it, a Platform
-- Admin's, with its own confirmation (security.osvfeed).
--
-- What is kept is about packages, never computers: the package asked
-- (ecosystem, name, full version), when, whether both answers were kept and
-- whether the version query came back whole, and for each of the package's
-- possible CVEs the distribution's word (affected or fixed) with the
-- advisory id. A computer's matches are decided on every read from its own
-- inventory and these rows; nothing here names a computer, customer or
-- hostname. VulnFeedService is the only writer.
ALTER TABLE "VulnFeedSetting" DROP CONSTRAINT "VulnFeedSetting_feed_check";
ALTER TABLE "VulnFeedSetting" ADD CONSTRAINT "VulnFeedSetting_feed_check" CHECK ("feed" IN ('kev', 'epss', 'nvd', 'msrc', 'apps', 'osv'));
INSERT INTO "VulnFeedSetting" ("feed", "enabled") VALUES ('osv', false) ON CONFLICT ("feed") DO NOTHING;

CREATE TABLE "VulnDistroQuery" (
    "key" TEXT NOT NULL,
    "ecosystem" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "version" TEXT NOT NULL,
    "ok" BOOLEAN NOT NULL,
    "complete" BOOLEAN NOT NULL,
    "fetchedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "VulnDistroQuery_pkey" PRIMARY KEY ("key"),
    CONSTRAINT "VulnDistroQuery_ecosystem_check" CHECK ("ecosystem" ~ '^(Debian:[0-9]{1,2}|Ubuntu:[0-9]{2}\.[0-9]{2}(:LTS)?|AlmaLinux:[0-9]{1,2}|Rocky Linux:[0-9]{1,2})$'),
    CONSTRAINT "VulnDistroQuery_name_check" CHECK ("name" ~ '^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$'),
    CONSTRAINT "VulnDistroQuery_version_check" CHECK ("version" ~ '^[0-9A-Za-z][0-9A-Za-z.+~:^_-]{0,99}$'),
    CONSTRAINT "VulnDistroQuery_key_check" CHECK ("key" = "ecosystem" || '|' || "name" || '|' || "version"),
    CONSTRAINT "VulnDistroQuery_complete_check" CHECK ("ok" OR NOT "complete")
);
CREATE INDEX "VulnDistroQuery_fetchedAt_idx" ON "VulnDistroQuery"("fetchedAt");

CREATE TABLE "VulnDistroVerdict" (
    "key" TEXT NOT NULL,
    "cveId" TEXT NOT NULL,
    "state" TEXT NOT NULL,
    "advisory" TEXT NOT NULL,
    CONSTRAINT "VulnDistroVerdict_pkey" PRIMARY KEY ("key", "cveId"),
    CONSTRAINT "VulnDistroVerdict_cveId_check" CHECK ("cveId" ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    CONSTRAINT "VulnDistroVerdict_state_check" CHECK ("state" IN ('affected', 'fixed')),
    CONSTRAINT "VulnDistroVerdict_advisory_check" CHECK ("advisory" ~ '^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9:._-]{1,48}$'),
    CONSTRAINT "VulnDistroVerdict_key_fkey" FOREIGN KEY ("key") REFERENCES "VulnDistroQuery"("key") ON DELETE CASCADE ON UPDATE CASCADE
);

-- A refused answer keeps no verdict, and `fixed` needs a whole version answer:
-- a CVE missing from a cut list is never read as fixed.
CREATE OR REPLACE FUNCTION vuln_distro_verdict_ok() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM "VulnDistroQuery" q WHERE q."key" = NEW."key" AND q."ok") THEN
    RAISE EXCEPTION 'a distribution verdict needs a kept answer for its package' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW."state" = 'fixed' AND NOT EXISTS (SELECT 1 FROM "VulnDistroQuery" q WHERE q."key" = NEW."key" AND q."complete") THEN
    RAISE EXCEPTION 'fixed needs a complete answer for the installed version' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER vuln_distro_verdict_ok BEFORE INSERT OR UPDATE ON "VulnDistroVerdict" FOR EACH ROW EXECUTE FUNCTION vuln_distro_verdict_ok();

-- 0.111 Catalog: only L3 and above enable scripts (the owner's rule of 2026-12-01).
--
-- The shipped L3 — Senior Technician preset now carries `scripts: "enable"`,
-- which produces the business capability `scripts:enable` (propose an approved
-- version to the approval signer's allowlist, or revoke it; it runs nothing).
-- The preset seed never overwrites a stored row, so the shipped row is moved
-- here, once, and only while it still says what 0.23 shipped ("off"): a
-- preset an admin already changed keeps their choice. Cloned and custom
-- presets are not touched.
UPDATE "TechnicianPreset"
SET "policy" = jsonb_set("policy", '{scripts}', '"enable"'),
    "capabilities" = CASE WHEN 'scripts:enable' = ANY ("capabilities") THEN "capabilities"
                          ELSE array_append("capabilities", 'scripts:enable') END,
    "version" = "version" + 1,
    "updatedAt" = now()
WHERE "key" = 'l3-senior' AND "builtIn" = true AND "policy" ->> 'scripts' = 'off';

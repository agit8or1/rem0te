-- 0.197.1 (§188): a computer could stay "live" in a revoked patch policy.
--
-- 0072 keeps "live" true only under an ACTIVE policy with two triggers: this
-- one refuses live = true unless the policy is ACTIVE, and patch_policy_release
-- clears a policy's live rows when it leaves ACTIVE. Under READ COMMITTED they
-- can miss each other: the sweep's goLive read the policy as ACTIVE and set
-- live, while a revoke committing at the same moment cleared only the rows
-- that were live in its snapshot. The new live row survived under a REVOKED
-- policy, and nothing would ever clear it, so its computers could join no
-- other policy (COMPUTER_IN_POLICY). e2e-r05-races hit it about once in eight
-- runs. Reading the policy FOR SHARE makes the two wait for each other: a
-- revoke that comes after waits, then its release clears the row; one that
-- came first is seen, and live = true is refused.

CREATE OR REPLACE FUNCTION patch_policy_computer_live() RETURNS trigger AS $$
BEGIN
  IF NEW."live" AND NOT EXISTS (SELECT 1 FROM "PatchPolicy" WHERE "id" = NEW."policyId" AND "status" = 'ACTIVE' FOR SHARE) THEN
    RAISE EXCEPTION 'a computer is live only in an ACTIVE patch policy' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

-- Repair anything the race left behind (production had none on 2026-12-14).
UPDATE "PatchPolicyComputer" c SET "live" = false
  WHERE c."live" AND NOT EXISTS (SELECT 1 FROM "PatchPolicy" p WHERE p."id" = c."policyId" AND p."status" = 'ACTIVE');

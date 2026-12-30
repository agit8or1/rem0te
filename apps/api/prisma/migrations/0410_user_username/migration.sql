-- 0.323 (§342–§343, sec.username-sign-in; docs/sign-in.md): sign in with a
-- username, the owner's request of 2026-12-30 ("make it like the other
-- projects": Django's username, letters, digits and @ . + _ -, up to 150).
--
-- "User"."username": unique, 3 to 150 characters of that charset, stored
-- lowercased (so the unique index is case-insensitive in effect). Every
-- existing account is given one here, from its email's local part, by the
-- same rule as apps/api/src/auth/username.ts (usernameBase, usernameCandidate,
-- assignUsernames): lowercased, other characters removed, a local part under 3
-- characters falling back to the whole address and that to 'user'; a collision
-- takes the next free numeric suffix (bob, bob2, bob3, ...), in order of
-- creation and then id. Deterministic, never random. Then NOT NULL.
--
-- An insert that names no username (or an empty one) is given one by the same
-- rule (trigger "User_username_default"), so every way an account is made -
-- invitations, SSO provisioning, the seed, registration, any script - ends
-- with a username. Emails and every other column are untouched.

ALTER TYPE "ActivityAction" ADD VALUE 'USER_USERNAME_CHANGED';

CREATE FUNCTION rem0te_username_base(email TEXT) RETURNS TEXT
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE b TEXT;
BEGIN
  b := lower(regexp_replace(split_part(coalesce(email, ''), '@', 1), '[^A-Za-z0-9@.+_-]', '', 'g'));
  IF length(b) < 3 THEN b := lower(regexp_replace(coalesce(email, ''), '[^A-Za-z0-9@.+_-]', '', 'g')); END IF;
  IF length(b) < 3 THEN b := 'user'; END IF;
  RETURN left(b, 150);
END $$;

CREATE FUNCTION rem0te_username_for(email TEXT, self_id TEXT) RETURNS TEXT
LANGUAGE plpgsql AS $$
DECLARE
  base TEXT := rem0te_username_base(email);
  n INT := 1;
  cand TEXT := base;
BEGIN
  WHILE EXISTS (SELECT 1 FROM "User" WHERE "username" = cand AND "id" IS DISTINCT FROM self_id) LOOP
    n := n + 1;
    cand := left(base, 150 - length(n::TEXT)) || n::TEXT;
  END LOOP;
  RETURN cand;
END $$;

ALTER TABLE "User" ADD COLUMN "username" TEXT;
CREATE UNIQUE INDEX "User_username_key" ON "User"("username");

DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT "id", "email" FROM "User" ORDER BY "createdAt", "id" LOOP
    UPDATE "User" SET "username" = rem0te_username_for(r."email", r."id") WHERE "id" = r."id";
  END LOOP;
END $$;

CREATE FUNCTION rem0te_username_default() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW."username" IS NULL OR NEW."username" = '' THEN
    NEW."username" := rem0te_username_for(NEW."email", NEW."id");
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER "User_username_default" BEFORE INSERT ON "User"
  FOR EACH ROW EXECUTE FUNCTION rem0te_username_default();

ALTER TABLE "User" ALTER COLUMN "username" SET DEFAULT '';
ALTER TABLE "User" ALTER COLUMN "username" SET NOT NULL;
ALTER TABLE "User" ADD CONSTRAINT "User_username_check" CHECK ("username" ~ '^[a-z0-9@.+_-]{3,150}$');

-- 0.185 (§175; docs/SECURITY-AUDIT.md, "0.185"). Per-user tray keys for the
-- standard agent.
--
-- Until 0.185 a standard computer's tray held ONE key per computer
-- (Endpoint.trayKeyId/trayKeyHash), written to C:\ProgramData\Rem0te\tray\tray.json
-- with read access for BUILTIN\Users, and the Windows account a request came
-- from was whatever the caller put in `localUser`. Any local user could read
-- the key, claim to be another, and open that person's support chat.
--
-- Now the standard heartbeat (SYSTEM) pairs one key per signed-in Windows
-- account, over the device secret, and writes it where only that account (and
-- SYSTEM and Administrators) can read it. The server binds the account to the
-- key: a request with a per-user key is that account, whatever its body says.
-- The per-computer key still works for what any local user may do (status,
-- support requests, unelevated self-help) and never for chat.
--
-- Written only by TrayService (pair), deleted only with the computer.

CREATE TABLE "TrayUserKey" (
    "id" TEXT NOT NULL,
    "endpointId" TEXT NOT NULL,
    "localUser" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "keyHash" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "TrayUserKey_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "TrayUserKey_endpointId_fkey" FOREIGN KEY ("endpointId") REFERENCES "Endpoint"("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "TrayUserKey_keyId_check" CHECK ("keyId" ~ '^[0-9a-f]{24}$'),
    CONSTRAINT "TrayUserKey_keyHash_check" CHECK ("keyHash" ~ '^[0-9a-f]{64}$'),
    CONSTRAINT "TrayUserKey_localUser_check" CHECK (char_length("localUser") BETWEEN 1 AND 64 AND "localUser" !~ '[[:cntrl:]]')
);

CREATE UNIQUE INDEX "TrayUserKey_keyId_key" ON "TrayUserKey"("keyId");
CREATE UNIQUE INDEX "TrayUserKey_endpointId_localUser_key" ON "TrayUserKey"("endpointId", "localUser");

-- 0.309.1 (sc.run linux, §258 exception, §313a; the owner's decision of
-- 2026-12-28): a script version is PowerShell for Windows or POSIX sh for
-- Linux, and a Linux one declares no parameters (nothing from the portal
-- reaches the shell). Adding a language stays a migration on purpose.
ALTER TABLE "ScriptVersion" DROP CONSTRAINT "ScriptVersion_language";
ALTER TABLE "ScriptVersion" DROP CONSTRAINT "ScriptVersion_target_os";
ALTER TABLE "ScriptVersion" ADD CONSTRAINT "ScriptVersion_language_os" CHECK (
  ("language" = 'powershell' AND "targetOs" = 'windows')
  OR ("language" = 'sh' AND "targetOs" = 'linux' AND "parameters" = '[]'::jsonb)
);

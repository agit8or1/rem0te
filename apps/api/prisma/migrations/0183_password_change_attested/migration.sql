-- 0.222 (§217, sec.rotation-notify-unrotatable): when access is revoked from
-- someone a Linux, macOS or Managed Secure Access computer's permanent
-- password was shown to, the server cannot rotate it. A person with
-- computers:edit attests, with a step-up, that it was changed on the device;
-- this is the audit action for that attestation. Additive: one enum value,
-- no table or column (the attestation is also written on the offboarding
-- case's rotation row, in its JSON).
ALTER TYPE "ActivityAction" ADD VALUE 'ENDPOINT_PASSWORD_CHANGE_ATTESTED';

-- Harden defaults for objects created by the postgres migration role.
-- The connected Supabase role cannot alter supabase_admin's default ACLs.
-- Existing public tables are hardened by migration 202612210015.
BEGIN;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE TRUNCATE, REFERENCES, TRIGGER, MAINTAIN
  ON TABLES FROM PUBLIC, anon, authenticated;

COMMIT;

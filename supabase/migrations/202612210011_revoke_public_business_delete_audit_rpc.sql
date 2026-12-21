-- The audit function is a trigger implementation detail, not a callable API.
-- Trigger execution does not require callers to hold EXECUTE on the trigger function.
BEGIN;

REVOKE ALL ON FUNCTION public.wafy_audit_business_delete()
  FROM PUBLIC, anon, authenticated;

COMMIT;

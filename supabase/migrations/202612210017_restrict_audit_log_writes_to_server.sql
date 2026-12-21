-- Audit records are written only by guarded SECURITY DEFINER routines/triggers.
-- Prevent clients from forging arbitrary audit entries.
BEGIN;

REVOKE INSERT ON TABLE public.audit_logs
  FROM PUBLIC, anon, authenticated;

DROP POLICY IF EXISTS audit_insert ON public.audit_logs;

COMMIT;

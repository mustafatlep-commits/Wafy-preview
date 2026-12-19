-- WAFY: retain an audit entry whenever a business is physically deleted.
-- Run once in Supabase SQL Editor after reviewing the function and trigger.
-- audit_logs.business_id is expected to use ON DELETE SET NULL.

CREATE OR REPLACE FUNCTION public.wafy_audit_business_delete()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.audit_logs (
    business_id,
    user_id,
    action,
    details,
    created_at
  )
  VALUES (
    OLD.id,
    auth.uid(),
    'business.deleted',
    jsonb_build_object(
      'business_id', OLD.id,
      'business_name', OLD.name,
      'deleted_at', now()
    ),
    now()
  );

  RETURN OLD;
END;
$$;

DROP TRIGGER IF EXISTS wafy_business_delete_audit ON public.businesses;

CREATE TRIGGER wafy_business_delete_audit
BEFORE DELETE ON public.businesses
FOR EACH ROW
EXECUTE FUNCTION public.wafy_audit_business_delete();

-- Allow the platform Super Admin to archive/restore customers for any selected business.
-- Apply this migration in Supabase SQL Editor.

CREATE OR REPLACE FUNCTION public.wafy_archive_customer(
  p_business_id uuid,
  p_customer_id uuid,
  p_archive boolean DEFAULT true
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_archived_at timestamptz;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'يجب تسجيل الدخول أولاً';
  END IF;

  -- Platform admins may manage customers across businesses.
  -- Otherwise, require an active owner/admin membership in this business.
  IF NOT COALESCE(public.is_platform_admin(), false)
     AND NOT EXISTS (
       SELECT 1
       FROM public.business_members AS bm
       WHERE bm.business_id = p_business_id
         AND bm.user_id = (SELECT auth.uid())
         AND bm.is_active = true
         AND bm.role IN ('owner', 'admin')
     ) THEN
    RAISE EXCEPTION 'ليست لديك صلاحية إدارة عملاء هذا النشاط';
  END IF;

  UPDATE public.customers
  SET archived_at = CASE
    WHEN p_archive THEN COALESCE(archived_at, now())
    ELSE NULL
  END
  WHERE id = p_customer_id
    AND business_id = p_business_id
  RETURNING archived_at INTO v_archived_at;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'العميل غير موجود في هذا النشاط';
  END IF;

  RETURN jsonb_build_object(
    'success', true,
    'archived_at', v_archived_at
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_archive_customer(uuid, uuid, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.wafy_archive_customer(uuid, uuid, boolean) TO authenticated;

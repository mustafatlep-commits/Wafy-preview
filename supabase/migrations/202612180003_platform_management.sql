-- WAFY platform management: create a business and assign its initial owner atomically.
-- Apply this migration in Supabase SQL Editor before using the Add Business action.

CREATE OR REPLACE FUNCTION public.wafy_platform_create_business(
  p_name text,
  p_category text DEFAULT NULL,
  p_phone text DEFAULT NULL,
  p_email text DEFAULT NULL,
  p_address text DEFAULT NULL,
  p_owner_user_id uuid DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_business_id uuid;
BEGIN
  IF auth.uid() IS NULL OR NOT COALESCE(public.is_platform_admin(), false) THEN
    RAISE EXCEPTION 'هذه العملية متاحة لصاحب المنصة فقط';
  END IF;

  IF NULLIF(btrim(p_name), '') IS NULL OR p_owner_user_id IS NULL THEN
    RAISE EXCEPTION 'اسم النشاط ومعرّف حساب المالك مطلوبان';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM auth.users WHERE id = p_owner_user_id) THEN
    RAISE EXCEPTION 'حساب المالك غير موجود في Supabase Auth';
  END IF;

  INSERT INTO public.businesses (name, category, status, business_type, address, phone, email)
  VALUES (btrim(p_name), NULLIF(btrim(p_category), ''), 'active',
          NULLIF(btrim(p_category), ''), NULLIF(btrim(p_address), ''),
          NULLIF(btrim(p_phone), ''), NULLIF(btrim(p_email), ''))
  RETURNING id INTO v_business_id;

  INSERT INTO public.business_members (business_id, user_id, role, is_active)
  VALUES (v_business_id, p_owner_user_id, 'owner', true);

  RETURN jsonb_build_object('success', true, 'business_id', v_business_id);
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_platform_create_business(text, text, text, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.wafy_platform_create_business(text, text, text, text, text, uuid) TO authenticated;

-- Explicit platform-level access to participant records, independent of business membership.
DROP POLICY IF EXISTS platform_admin_manage_business_members ON public.business_members;
CREATE POLICY platform_admin_manage_business_members
  ON public.business_members
  FOR ALL
  TO authenticated
  USING (COALESCE(public.is_platform_admin(), false))
  WITH CHECK (COALESCE(public.is_platform_admin(), false));

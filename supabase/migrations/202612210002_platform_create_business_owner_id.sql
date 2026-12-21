-- WAFY: add the UUID-based owner assignment used by the platform invitation flow.
-- Keep the legacy email-signature function available for backward compatibility.
-- This overload intentionally has no default arguments to avoid ambiguity with
-- the legacy text-email overload for calls that omit the owner parameter.
BEGIN;

-- The preceding legacy migration created this same UUID signature with defaults.
-- PostgreSQL cannot remove those defaults via CREATE OR REPLACE, so drop and recreate
-- the function inside this transaction before installing the unambiguous signature.
DROP FUNCTION IF EXISTS public.wafy_platform_create_business(text, text, text, text, text, uuid);

CREATE FUNCTION public.wafy_platform_create_business(
  p_name text,
  p_category text,
  p_phone text,
  p_email text,
  p_address text,
  p_owner_user_id uuid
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

REVOKE ALL ON FUNCTION public.wafy_platform_create_business(text, text, text, text, text, uuid)
  FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_platform_create_business(text, text, text, text, text, uuid)
  TO authenticated;

COMMIT;

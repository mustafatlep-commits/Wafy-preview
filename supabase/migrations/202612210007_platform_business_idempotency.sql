-- Idempotent platform business creation: retries with the same request UUID
-- return the original business instead of creating another business/member row.
BEGIN;

CREATE TABLE IF NOT EXISTS public.wafy_platform_business_requests (
  admin_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  request_id uuid NOT NULL,
  payload_hash text NOT NULL,
  business_id uuid NOT NULL REFERENCES public.businesses(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (admin_user_id, request_id)
);

ALTER TABLE public.wafy_platform_business_requests ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.wafy_platform_business_requests FROM PUBLIC, anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION public.wafy_platform_create_business(
  p_name text, p_category text, p_phone text, p_email text, p_address text,
  p_owner_user_id uuid, p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_admin_id uuid;
  v_business_id uuid;
  v_payload_hash text;
  v_existing_hash text;
  v_existing_business_id uuid;
BEGIN
  v_admin_id := auth.uid();
  IF v_admin_id IS NULL OR NOT COALESCE(public.is_platform_admin(), false) THEN
    RAISE EXCEPTION 'هذه العملية متاحة لصاحب المنصة فقط';
  END IF;
  IF NULLIF(btrim(p_name), '') IS NULL OR p_owner_user_id IS NULL OR p_request_id IS NULL THEN
    RAISE EXCEPTION 'اسم النشاط ومعرّف المالك ورقم الطلب مطلوبة';
  END IF;

  v_payload_hash := pg_catalog.md5(pg_catalog.jsonb_build_object(
    'name', btrim(p_name),
    'category', NULLIF(btrim(p_category), ''),
    'phone', NULLIF(btrim(p_phone), ''),
    'email', NULLIF(pg_catalog.lower(btrim(p_email)), ''),
    'address', NULLIF(btrim(p_address), ''),
    'owner_user_id', p_owner_user_id
  )::text);

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(v_admin_id::text),
    pg_catalog.hashtext(p_request_id::text)
  );

  SELECT r.payload_hash, r.business_id
    INTO v_existing_hash, v_existing_business_id
  FROM public.wafy_platform_business_requests r
  WHERE r.admin_user_id = v_admin_id AND r.request_id = p_request_id;

  IF FOUND THEN
    IF v_existing_hash <> v_payload_hash THEN
      RAISE EXCEPTION 'Request ID was already used with different business details';
    END IF;
    RETURN pg_catalog.jsonb_build_object(
      'success', true, 'business_id', v_existing_business_id, 'replayed', true
    );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM auth.users u WHERE u.id = p_owner_user_id) THEN
    RAISE EXCEPTION 'حساب المالك غير موجود في Supabase Auth';
  END IF;

  INSERT INTO public.businesses (name, category, status, business_type, address, phone, email)
  VALUES (
    btrim(p_name), NULLIF(btrim(p_category), ''), 'active',
    NULLIF(btrim(p_category), ''), NULLIF(btrim(p_address), ''),
    NULLIF(btrim(p_phone), ''), NULLIF(pg_catalog.lower(btrim(p_email)), '')
  )
  RETURNING id INTO v_business_id;

  INSERT INTO public.business_members (business_id, user_id, role, is_active)
  VALUES (v_business_id, p_owner_user_id, 'owner', true);

  INSERT INTO public.wafy_platform_business_requests
    (admin_user_id, request_id, payload_hash, business_id)
  VALUES (v_admin_id, p_request_id, v_payload_hash, v_business_id);

  RETURN pg_catalog.jsonb_build_object(
    'success', true, 'business_id', v_business_id, 'replayed', false
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_platform_create_business(text, text, text, text, text, uuid)
  FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.wafy_platform_create_business(text, text, text, text, text, uuid, uuid)
  FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_platform_create_business(text, text, text, text, text, uuid, uuid)
  TO authenticated;

COMMIT;

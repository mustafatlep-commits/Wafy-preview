-- Close the direct-RPC path that could enroll arbitrary existing Auth users.
-- New branch assignments must pass through the invitation Edge Function, which
-- verifies the caller, target email, invitation state, and business boundaries.

BEGIN;

CREATE OR REPLACE FUNCTION public.wafy_manage_branch_member(
  p_branch_id uuid,
  p_user_id uuid,
  p_role text,
  p_is_active boolean DEFAULT true
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_business_id uuid;
  v_is_platform_admin boolean;
  v_is_business_admin boolean;
  v_is_branch_manager boolean;
  v_existing_role text;
  v_member_id uuid;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'يجب تسجيل الدخول أولاً';
  END IF;
  IF p_user_id IS NULL OR p_is_active IS NULL OR p_role IS NULL OR p_role NOT IN ('manager', 'staff') THEN
    RAISE EXCEPTION 'بيانات موظف الفرع غير صحيحة';
  END IF;

  SELECT b.business_id INTO v_business_id
  FROM public.branches b
  WHERE b.id = p_branch_id AND b.is_active = true;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'الفرع غير موجود أو غير نشط';
  END IF;

  v_is_platform_admin := COALESCE(public.is_platform_admin(), false);
  SELECT EXISTS (
    SELECT 1 FROM public.business_members bm
    WHERE bm.business_id = v_business_id
      AND bm.user_id = auth.uid()
      AND bm.is_active = true
      AND bm.role IN ('owner', 'admin')
  ) INTO v_is_business_admin;

  PERFORM 1
  FROM public.branch_members own
  WHERE own.branch_id = p_branch_id
    AND own.user_id = auth.uid()
    AND own.is_active = true
    AND own.role = 'manager'
  FOR UPDATE;

  SELECT EXISTS (
    SELECT 1 FROM public.branch_members bm
    WHERE bm.branch_id = p_branch_id
      AND bm.user_id = auth.uid()
      AND bm.is_active = true
      AND bm.role = 'manager'
  ) INTO v_is_branch_manager;

  IF NOT (v_is_platform_admin OR v_is_business_admin OR v_is_branch_manager) THEN
    RAISE EXCEPTION 'ليست لديك صلاحية إدارة موظفي هذا الفرع';
  END IF;

  IF EXISTS (
    SELECT 1 FROM public.business_members target
    WHERE target.business_id = v_business_id
      AND target.user_id = p_user_id
  ) THEN
    RAISE EXCEPTION 'هذا المستخدم لديه سجل عضوية عامة في النشاط؛ لا تضفه كموظف فرع';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(p_branch_id::text),
    pg_catalog.hashtext(p_user_id::text)
  );

  SELECT bm.role INTO v_existing_role
  FROM public.branch_members bm
  WHERE bm.branch_id = p_branch_id AND bm.user_id = p_user_id
  FOR UPDATE;

  -- This client-callable RPC may only update an already invited/assigned member.
  -- New membership creation is exclusively performed by the guarded Edge Function.
  IF NOT FOUND THEN
    RAISE EXCEPTION 'لا يمكن إضافة عضو جديد مباشرة؛ أرسل دعوة آمنة أولاً';
  END IF;

  IF NOT (v_is_platform_admin OR v_is_business_admin) THEN
    IF p_role <> 'staff' OR p_user_id = auth.uid() OR v_existing_role = 'manager' THEN
      RAISE EXCEPTION 'مسؤول الفرع يستطيع إدارة موظفي فرعه فقط ولا يمكنه منح صلاحية مسؤول';
    END IF;
  END IF;

  UPDATE public.branch_members
  SET role = p_role, is_active = p_is_active
  WHERE branch_id = p_branch_id AND user_id = p_user_id
  RETURNING id INTO v_member_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'تعذر تحديث عضوية موظف الفرع';
  END IF;

  RETURN jsonb_build_object('success', true, 'membership_id', v_member_id);
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_manage_branch_member(uuid, uuid, text, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_manage_branch_member(uuid, uuid, text, boolean) TO authenticated;

-- The invitation Edge Function is the only path that creates branch assignments.
GRANT INSERT, UPDATE ON TABLE public.branch_members TO service_role;

COMMIT;

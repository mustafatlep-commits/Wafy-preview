-- WAFY: stage invitation replacements and activate only after delivery succeeds.
BEGIN;

ALTER TABLE public.wafy_pending_invitations
  ADD COLUMN IF NOT EXISTS delivery_confirmed_at timestamptz;

-- Existing invitations were issued by the previous flow and are already delivered.
UPDATE public.wafy_pending_invitations
SET delivery_confirmed_at = created_at
WHERE delivery_confirmed_at IS NULL
  AND revoked_at IS NULL;

DROP INDEX IF EXISTS public.wafy_pending_branch_invitation_unique;
DROP INDEX IF EXISTS public.wafy_pending_owner_invitation_unique;
CREATE UNIQUE INDEX wafy_pending_branch_invitation_unique
  ON public.wafy_pending_invitations (branch_id, email)
  WHERE invitation_type = 'branch_staff'
    AND delivery_confirmed_at IS NOT NULL
    AND accepted_at IS NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX wafy_pending_owner_invitation_unique
  ON public.wafy_pending_invitations (email)
  WHERE invitation_type = 'business_owner'
    AND delivery_confirmed_at IS NOT NULL
    AND accepted_at IS NULL AND revoked_at IS NULL;

CREATE OR REPLACE FUNCTION public.wafy_accept_pending_invitation(
  p_invitation_id uuid, p_token_hash text, p_user_id uuid, p_verified_email text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_invitation public.wafy_pending_invitations%ROWTYPE;
  v_user_email text;
  v_rows integer;
  v_business_id uuid;
  v_name text;
  v_category text;
  v_phone text;
  v_business_email text;
  v_address text;
  v_authorized boolean := false;
  v_scope text;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN RAISE EXCEPTION 'Service role required'; END IF;
  IF p_invitation_id IS NULL OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR p_user_id IS NULL OR NULLIF(pg_catalog.btrim(p_verified_email), '') IS NULL THEN
    RAISE EXCEPTION 'بيانات قبول الدعوة غير صحيحة';
  END IF;
  SELECT pg_catalog.lower(u.email) INTO v_user_email FROM auth.users u
   WHERE u.id = p_user_id AND u.email_confirmed_at IS NOT NULL;
  IF v_user_email IS NULL OR v_user_email <> pg_catalog.lower(pg_catalog.btrim(p_verified_email)) THEN
    RAISE EXCEPTION 'يجب تأكيد البريد الإلكتروني المطابق للدعوة أولاً';
  END IF;
  -- Read the scope first, then take the advisory lock before any row lock.
  SELECT i.* INTO v_invitation FROM public.wafy_pending_invitations i
   WHERE i.id = p_invitation_id AND i.token_hash = p_token_hash;
  IF NOT FOUND THEN RAISE EXCEPTION 'الدعوة غير موجودة أو أن رمزها غير صحيح'; END IF;
  IF v_invitation.invitation_type = 'branch_staff' THEN
    v_scope := 'branch_staff:' || v_invitation.branch_id::text || ':' || v_invitation.email;
  ELSE
    v_scope := 'business_owner:' || v_invitation.email;
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));
  SELECT i.* INTO v_invitation FROM public.wafy_pending_invitations i
   WHERE i.id = p_invitation_id AND i.token_hash = p_token_hash FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'الدعوة غير موجودة أو أن رمزها غير صحيح'; END IF;
  IF v_invitation.email <> v_user_email THEN RAISE EXCEPTION 'هذا الرابط مخصص لبريد إلكتروني آخر'; END IF;
  IF v_invitation.accepted_at IS NOT NULL THEN
    IF v_invitation.accepted_by = p_user_id THEN
      RETURN pg_catalog.jsonb_build_object('success', true, 'invitation_type', v_invitation.invitation_type,
        'business_id', COALESCE(v_invitation.created_business_id, v_invitation.business_id),
        'branch_id', v_invitation.branch_id, 'requires_password_setup', v_invitation.requires_password_setup, 'replayed', true);
    END IF;
    RAISE EXCEPTION 'تم استخدام هذه الدعوة من قبل';
  END IF;
  IF v_invitation.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'تم إلغاء هذه الدعوة'; END IF;
  IF v_invitation.expires_at <= pg_catalog.now() THEN RAISE EXCEPTION 'انتهت صلاحية هذه الدعوة'; END IF;

  -- Possession of the unguessable token proves delivery. This also closes the
  -- small race where a recipient opens an email before the sender's RPC returns.
  UPDATE public.wafy_pending_invitations
  SET revoked_at = pg_catalog.now()
  WHERE id <> v_invitation.id
    AND invitation_type = v_invitation.invitation_type
    AND email = v_invitation.email
    AND delivery_confirmed_at IS NOT NULL
    AND accepted_at IS NULL AND revoked_at IS NULL
    AND ((v_invitation.invitation_type = 'branch_staff' AND branch_id = v_invitation.branch_id)
      OR v_invitation.invitation_type = 'business_owner');
  UPDATE public.wafy_pending_invitations
  SET delivery_confirmed_at = COALESCE(delivery_confirmed_at, pg_catalog.now())
  WHERE id = v_invitation.id;

  IF v_invitation.invitation_type = 'branch_staff' THEN
    PERFORM 1 FROM public.branches b WHERE b.id = v_invitation.branch_id
      AND b.business_id = v_invitation.business_id AND b.is_active = true FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير موجود أو غير نشط'; END IF;

    PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = v_invitation.invited_by FOR SHARE;
    v_authorized := FOUND;
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = v_invitation.invited_by AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND v_invitation.role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm WHERE bm.business_id = v_invitation.business_id
        AND bm.branch_id = v_invitation.branch_id AND bm.user_id = v_invitation.invited_by
        AND bm.role = 'manager' AND bm.is_active = true FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إضافة هذا الموظف'; END IF;

    IF v_invitation.role = 'manager' THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = v_invitation.invited_by FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm WHERE bm.business_id = v_invitation.business_id
          AND bm.user_id = v_invitation.invited_by AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر'; END IF;
    END IF;

    IF EXISTS (SELECT 1 FROM public.business_members bm
      WHERE bm.business_id = v_invitation.business_id AND bm.user_id = p_user_id) THEN
      RAISE EXCEPTION 'هذا الحساب لديه عضوية عامة في النشاط ولا يمكن إضافته كموظف فرع';
    END IF;
    IF v_invitation.role = 'staff' AND EXISTS (SELECT 1 FROM public.branch_members bm
      WHERE bm.business_id = v_invitation.business_id AND bm.branch_id = v_invitation.branch_id
        AND bm.user_id = p_user_id AND bm.role = 'manager' AND bm.is_active = false) THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = v_invitation.invited_by FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm WHERE bm.business_id = v_invitation.business_id
          AND bm.user_id = v_invitation.invited_by AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع تغيير دور مسؤول فرع سابق'; END IF;
    END IF;

    INSERT INTO public.branch_members AS existing_member (business_id, branch_id, user_id, role, is_active)
    VALUES (v_invitation.business_id, v_invitation.branch_id, p_user_id, v_invitation.role, true)
    ON CONFLICT (branch_id, user_id) DO UPDATE SET role = EXCLUDED.role, is_active = true
    WHERE existing_member.is_active = false;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN RAISE EXCEPTION 'هذا الحساب لديه عضوية نشطة بالفعل في الفرع'; END IF;
    UPDATE public.wafy_pending_invitations SET accepted_at = pg_catalog.now(), accepted_by = p_user_id
      WHERE id = v_invitation.id;
    RETURN pg_catalog.jsonb_build_object('success', true, 'invitation_type', 'branch_staff',
      'business_id', v_invitation.business_id, 'branch_id', v_invitation.branch_id,
      'requires_password_setup', v_invitation.requires_password_setup, 'membership_created', true);
  END IF;

  PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = v_invitation.invited_by FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إنشاء نشاط جديد'; END IF;
  v_name := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'name'), '');
  v_category := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'category'), '');
  v_phone := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'phone'), '');
  v_business_email := NULLIF(pg_catalog.lower(pg_catalog.btrim(v_invitation.business_payload ->> 'email')), '');
  v_address := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'address'), '');
  IF v_name IS NULL OR pg_catalog.length(v_name) > 120 OR COALESCE(pg_catalog.length(v_category),0) > 80
     OR COALESCE(pg_catalog.length(v_address),0) > 300
     OR (v_phone IS NOT NULL AND v_phone !~ '^[0-9]{11}$')
     OR (v_business_email IS NOT NULL AND v_business_email !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$') THEN
    RAISE EXCEPTION 'بيانات النشاط المحفوظة في الدعوة غير صالحة';
  END IF;
  INSERT INTO public.businesses (name, category, status, business_type, address, phone, email)
    VALUES (v_name, v_category, 'active', v_category, v_address, v_phone, v_business_email) RETURNING id INTO v_business_id;
  INSERT INTO public.business_members (business_id, user_id, role, is_active) VALUES (v_business_id, p_user_id, 'owner', true);
  UPDATE public.wafy_pending_invitations SET accepted_at = pg_catalog.now(), accepted_by = p_user_id,
    created_business_id = v_business_id WHERE id = v_invitation.id;
  RETURN pg_catalog.jsonb_build_object('success', true, 'invitation_type', 'business_owner',
    'business_id', v_business_id, 'requires_password_setup', v_invitation.requires_password_setup, 'membership_created', true);
END;
$function$;



CREATE OR REPLACE FUNCTION public.wafy_issue_pending_invitation(
  p_invitation_id uuid, p_invitation_type text, p_email text, p_token_hash text,
  p_invited_by uuid, p_business_id uuid, p_branch_id uuid, p_role text,
  p_requires_password_setup boolean, p_business_payload jsonb, p_expires_at timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_email text;
  v_scope text;
  v_authorized boolean := false;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN
    RAISE EXCEPTION 'Service role required';
  END IF;
  v_email := pg_catalog.lower(pg_catalog.btrim(p_email));
  IF p_invitation_id IS NULL OR p_invited_by IS NULL OR p_token_hash IS NULL
     OR p_token_hash !~ '^[0-9a-f]{64}$'
     OR v_email IS NULL OR pg_catalog.length(v_email) > 320
     OR v_email !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$'
     OR p_expires_at IS NULL OR p_expires_at <= pg_catalog.now()
     OR p_expires_at > pg_catalog.now() + interval '8 days'
     OR p_requires_password_setup IS NULL THEN
    RAISE EXCEPTION 'بيانات إصدار الدعوة غير صحيحة';
  END IF;

  -- All operations for the same invitation scope acquire this lock before
  -- taking any invitation, branch, or authorization row locks.
  IF p_invitation_type = 'branch_staff' THEN
    IF p_business_id IS NULL OR p_branch_id IS NULL
       OR p_role IS NULL OR p_role NOT IN ('manager','staff')
       OR p_business_payload IS NOT NULL THEN
      RAISE EXCEPTION 'بيانات دعوة الفرع غير صحيحة';
    END IF;
    v_scope := 'branch_staff:' || p_branch_id::text || ':' || v_email;
  ELSIF p_invitation_type = 'business_owner' THEN
    IF p_business_id IS NOT NULL OR p_branch_id IS NOT NULL OR p_role IS NOT NULL
       OR p_business_payload IS NULL
       OR pg_catalog.jsonb_typeof(p_business_payload) <> 'object'
       OR NULLIF(pg_catalog.btrim(p_business_payload ->> 'name'),'') IS NULL THEN
      RAISE EXCEPTION 'بيانات دعوة صاحب النشاط غير صحيحة';
    END IF;
    v_scope := 'business_owner:' || v_email;
  ELSE
    RAISE EXCEPTION 'نوع الدعوة غير صحيح';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));

  IF p_invitation_type = 'branch_staff' THEN
    PERFORM 1 FROM public.branches b
    WHERE b.id = p_branch_id AND b.business_id = p_business_id AND b.is_active = true
    FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير موجود أو غير نشط'; END IF;

    PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
    v_authorized := FOUND;
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm
      WHERE bm.business_id = p_business_id AND bm.user_id = p_invited_by
        AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND p_role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm
      WHERE bm.business_id = p_business_id AND bm.branch_id = p_branch_id
        AND bm.user_id = p_invited_by AND bm.is_active = true
        AND bm.role = 'manager' FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'ليس لديك صلاحية إصدار هذه الدعوة'; END IF;

    IF p_role = 'manager' THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm
        WHERE bm.business_id = p_business_id AND bm.user_id = p_invited_by
          AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر'; END IF;
    END IF;
  ELSE
    PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'دعوات أصحاب الأنشطة متاحة لصاحب المنصة فقط'; END IF;
  END IF;

  -- The previous delivered invitation remains valid until delivery succeeds.
  INSERT INTO public.wafy_pending_invitations (
    id, invitation_type, email, token_hash, invited_by, business_id, branch_id,
    role, requires_password_setup, business_payload, expires_at
  ) VALUES (
    p_invitation_id, p_invitation_type, v_email, p_token_hash, p_invited_by,
    p_business_id, p_branch_id, p_role, p_requires_password_setup, p_business_payload, p_expires_at
  );
  RETURN p_invitation_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.wafy_revoke_pending_invitation(
  p_invitation_id uuid,
  p_actor_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_invitation public.wafy_pending_invitations%ROWTYPE;
  v_authorized boolean := false;
  v_scope text;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN RAISE EXCEPTION 'Service role required'; END IF;
  IF p_invitation_id IS NULL OR p_actor_id IS NULL THEN RAISE EXCEPTION 'بيانات إلغاء الدعوة غير صحيحة'; END IF;
  SELECT i.* INTO v_invitation FROM public.wafy_pending_invitations i
    WHERE i.id = p_invitation_id;
  IF NOT FOUND THEN RETURN false; END IF;
  IF v_invitation.invitation_type = 'branch_staff' THEN
    v_scope := 'branch_staff:' || v_invitation.branch_id::text || ':' || v_invitation.email;
  ELSE
    v_scope := 'business_owner:' || v_invitation.email;
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));
  SELECT i.* INTO v_invitation FROM public.wafy_pending_invitations i
    WHERE i.id = p_invitation_id FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  IF v_invitation.accepted_at IS NOT NULL OR v_invitation.revoked_at IS NOT NULL
     OR v_invitation.expires_at <= pg_catalog.now() THEN RETURN false; END IF;

  PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_actor_id FOR SHARE;
  v_authorized := FOUND;
  IF v_invitation.invitation_type = 'business_owner' THEN
    IF NOT v_authorized THEN RAISE EXCEPTION 'دعوات أصحاب الأنشطة لا يلغيها إلا صاحب المنصة'; END IF;
  ELSE
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = p_actor_id AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND v_invitation.role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm WHERE bm.business_id = v_invitation.business_id
        AND bm.branch_id = v_invitation.branch_id AND bm.user_id = p_actor_id
        AND bm.is_active = true AND bm.role = 'manager' FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'ليس لديك صلاحية إلغاء هذه الدعوة'; END IF;
  END IF;

  UPDATE public.wafy_pending_invitations SET revoked_at = pg_catalog.now()
    WHERE id = v_invitation.id AND accepted_at IS NULL AND revoked_at IS NULL
      AND expires_at > pg_catalog.now();
  RETURN FOUND;
END;
$function$;

CREATE OR REPLACE FUNCTION public.wafy_activate_pending_invitation(
  p_invitation_id uuid,
  p_actor_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_invitation public.wafy_pending_invitations%ROWTYPE;
  v_authorized boolean := false;
  v_scope text;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN
    RAISE EXCEPTION 'Service role required';
  END IF;
  IF p_invitation_id IS NULL OR p_actor_id IS NULL THEN
    RAISE EXCEPTION 'بيانات تفعيل الدعوة غير صحيحة';
  END IF;

  SELECT i.* INTO v_invitation
  FROM public.wafy_pending_invitations i
  WHERE i.id = p_invitation_id;
  IF NOT FOUND THEN RETURN false; END IF;
  IF v_invitation.invitation_type = 'branch_staff' THEN
    v_scope := 'branch_staff:' || v_invitation.branch_id::text || ':' || v_invitation.email;
  ELSIF v_invitation.invitation_type = 'business_owner' THEN
    v_scope := 'business_owner:' || v_invitation.email;
  ELSE
    RETURN false;
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));
  SELECT i.* INTO v_invitation
  FROM public.wafy_pending_invitations i
  WHERE i.id = p_invitation_id
  FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  -- The recipient may have accepted immediately after opening the email,
  -- before this delivery-confirmation call reached the database.
  IF v_invitation.accepted_at IS NOT NULL THEN RETURN true; END IF;
  IF v_invitation.revoked_at IS NOT NULL OR v_invitation.expires_at <= pg_catalog.now() THEN
    RETURN false;
  END IF;
  IF v_invitation.delivery_confirmed_at IS NOT NULL THEN RETURN true; END IF;
  IF v_invitation.invited_by <> p_actor_id THEN
    RAISE EXCEPTION 'ليس لديك صلاحية تفعيل هذه الدعوة';
  END IF;

  IF v_invitation.invitation_type = 'branch_staff' THEN
    PERFORM 1 FROM public.branches b
    WHERE b.id = v_invitation.branch_id
      AND b.business_id = v_invitation.business_id
      AND b.is_active = true
    FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير موجود أو غير نشط'; END IF;

    PERFORM 1 FROM public.platform_admins pa
    WHERE pa.user_id = p_actor_id FOR SHARE;
    v_authorized := FOUND;
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = p_actor_id AND bm.is_active = true
        AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND v_invitation.role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.branch_id = v_invitation.branch_id
        AND bm.user_id = p_actor_id AND bm.is_active = true
        AND bm.role = 'manager' FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إضافة هذا الموظف'; END IF;
    IF v_invitation.role = 'manager' THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa
      WHERE pa.user_id = p_actor_id FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm
        WHERE bm.business_id = v_invitation.business_id
          AND bm.user_id = p_actor_id AND bm.is_active = true
          AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر'; END IF;
    END IF;
    v_scope := 'branch_staff:' || v_invitation.branch_id::text || ':' || v_invitation.email;
  ELSIF v_invitation.invitation_type = 'business_owner' THEN
    PERFORM 1 FROM public.platform_admins pa
    WHERE pa.user_id = p_actor_id FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'دعوات أصحاب الأنشطة متاحة لصاحب المنصة فقط'; END IF;
    v_scope := 'business_owner:' || v_invitation.email;
  ELSE
    RAISE EXCEPTION 'نوع الدعوة غير صحيح';
  END IF;

  UPDATE public.wafy_pending_invitations
  SET revoked_at = pg_catalog.now()
  WHERE id <> v_invitation.id
    AND invitation_type = v_invitation.invitation_type
    AND email = v_invitation.email
    AND accepted_at IS NULL AND revoked_at IS NULL
    AND delivery_confirmed_at IS NOT NULL
    AND ((v_invitation.invitation_type = 'branch_staff' AND branch_id = v_invitation.branch_id)
      OR v_invitation.invitation_type = 'business_owner');

  UPDATE public.wafy_pending_invitations
  SET delivery_confirmed_at = pg_catalog.now()
  WHERE id = v_invitation.id
    AND delivery_confirmed_at IS NULL
    AND accepted_at IS NULL AND revoked_at IS NULL
    AND expires_at > pg_catalog.now();
  RETURN FOUND;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_accept_pending_invitation(uuid,text,uuid,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_accept_pending_invitation(uuid,text,uuid,text)
  TO service_role;
REVOKE ALL ON FUNCTION public.wafy_issue_pending_invitation(uuid,text,text,text,uuid,uuid,uuid,text,boolean,jsonb,timestamptz)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_issue_pending_invitation(uuid,text,text,text,uuid,uuid,uuid,text,boolean,jsonb,timestamptz)
  TO service_role;
REVOKE ALL ON FUNCTION public.wafy_activate_pending_invitation(uuid,uuid)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_activate_pending_invitation(uuid,uuid)
  TO service_role;

COMMIT;
 OR v_email IS NULL
     OR v_email !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+
    IF p_business_id IS NULL OR p_branch_id IS NULL OR p_role NOT IN ('manager','staff')
       OR p_business_payload IS NOT NULL THEN
      RAISE EXCEPTION 'بيانات دعوة الفرع غير صحيحة';
    END IF;
    PERFORM 1 FROM public.branches b WHERE b.id = p_branch_id
      AND b.business_id = p_business_id AND b.is_active = true FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير موجود أو غير نشط'; END IF;

    PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
    v_authorized := FOUND;
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm WHERE bm.business_id = p_business_id
        AND bm.user_id = p_invited_by AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND p_role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm WHERE bm.business_id = p_business_id
        AND bm.branch_id = p_branch_id AND bm.user_id = p_invited_by
        AND bm.is_active = true AND bm.role = 'manager' FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'ليس لديك صلاحية إصدار هذه الدعوة'; END IF;
    IF p_role = 'manager' THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm WHERE bm.business_id = p_business_id
          AND bm.user_id = p_invited_by AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر'; END IF;
    END IF;
    v_scope := 'branch_staff:' || p_branch_id::text || ':' || v_email;
  ELSIF p_invitation_type = 'business_owner' THEN
    IF p_business_id IS NOT NULL OR p_branch_id IS NOT NULL OR p_role IS NOT NULL
       OR pg_catalog.jsonb_typeof(p_business_payload) <> 'object'
       OR NULLIF(pg_catalog.btrim(p_business_payload ->> 'name'),'') IS NULL THEN
      RAISE EXCEPTION 'بيانات دعوة صاحب النشاط غير صحيحة';
    END IF;
    PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'دعوات أصحاب الأنشطة متاحة لصاحب المنصة فقط'; END IF;
    v_scope := 'business_owner:' || v_email;
  ELSE
    RAISE EXCEPTION 'نوع الدعوة غير صحيح';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));
  -- Keep the previous delivered invitation valid until delivery of this replacement succeeds.
  INSERT INTO public.wafy_pending_invitations (
    id, invitation_type, email, token_hash, invited_by, business_id, branch_id,
    role, requires_password_setup, business_payload, expires_at
  ) VALUES (
    p_invitation_id, p_invitation_type, v_email, p_token_hash, p_invited_by, p_business_id,
    p_branch_id, p_role, p_requires_password_setup, p_business_payload, p_expires_at
  );
  RETURN p_invitation_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.wafy_activate_pending_invitation(
  p_invitation_id uuid,
  p_actor_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_invitation public.wafy_pending_invitations%ROWTYPE;
  v_authorized boolean := false;
  v_scope text;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN
    RAISE EXCEPTION 'Service role required';
  END IF;
  IF p_invitation_id IS NULL OR p_actor_id IS NULL THEN
    RAISE EXCEPTION 'بيانات تفعيل الدعوة غير صحيحة';
  END IF;

  SELECT i.* INTO v_invitation
  FROM public.wafy_pending_invitations i
  WHERE i.id = p_invitation_id
  FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  -- The recipient may have accepted immediately after opening the email,
  -- before this delivery-confirmation call reached the database.
  IF v_invitation.accepted_at IS NOT NULL THEN RETURN true; END IF;
  IF v_invitation.revoked_at IS NOT NULL OR v_invitation.expires_at <= pg_catalog.now() THEN
    RETURN false;
  END IF;
  IF v_invitation.delivery_confirmed_at IS NOT NULL THEN RETURN true; END IF;
  IF v_invitation.invited_by <> p_actor_id THEN
    RAISE EXCEPTION 'ليس لديك صلاحية تفعيل هذه الدعوة';
  END IF;

  IF v_invitation.invitation_type = 'branch_staff' THEN
    PERFORM 1 FROM public.branches b
    WHERE b.id = v_invitation.branch_id
      AND b.business_id = v_invitation.business_id
      AND b.is_active = true
    FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير موجود أو غير نشط'; END IF;

    PERFORM 1 FROM public.platform_admins pa
    WHERE pa.user_id = p_actor_id FOR SHARE;
    v_authorized := FOUND;
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = p_actor_id AND bm.is_active = true
        AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND v_invitation.role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.branch_id = v_invitation.branch_id
        AND bm.user_id = p_actor_id AND bm.is_active = true
        AND bm.role = 'manager' FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إضافة هذا الموظف'; END IF;
    IF v_invitation.role = 'manager' THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa
      WHERE pa.user_id = p_actor_id FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm
        WHERE bm.business_id = v_invitation.business_id
          AND bm.user_id = p_actor_id AND bm.is_active = true
          AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر'; END IF;
    END IF;
    v_scope := 'branch_staff:' || v_invitation.branch_id::text || ':' || v_invitation.email;
  ELSIF v_invitation.invitation_type = 'business_owner' THEN
    PERFORM 1 FROM public.platform_admins pa
    WHERE pa.user_id = p_actor_id FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'دعوات أصحاب الأنشطة متاحة لصاحب المنصة فقط'; END IF;
    v_scope := 'business_owner:' || v_invitation.email;
  ELSE
    RAISE EXCEPTION 'نوع الدعوة غير صحيح';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));
  UPDATE public.wafy_pending_invitations
  SET revoked_at = pg_catalog.now()
  WHERE id <> v_invitation.id
    AND invitation_type = v_invitation.invitation_type
    AND email = v_invitation.email
    AND accepted_at IS NULL AND revoked_at IS NULL
    AND delivery_confirmed_at IS NOT NULL
    AND ((v_invitation.invitation_type = 'branch_staff' AND branch_id = v_invitation.branch_id)
      OR v_invitation.invitation_type = 'business_owner');

  UPDATE public.wafy_pending_invitations
  SET delivery_confirmed_at = pg_catalog.now()
  WHERE id = v_invitation.id
    AND delivery_confirmed_at IS NULL
    AND accepted_at IS NULL AND revoked_at IS NULL
    AND expires_at > pg_catalog.now();
  RETURN FOUND;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_accept_pending_invitation(uuid,text,uuid,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_accept_pending_invitation(uuid,text,uuid,text)
  TO service_role;
REVOKE ALL ON FUNCTION public.wafy_issue_pending_invitation(uuid,text,text,text,uuid,uuid,uuid,text,boolean,jsonb,timestamptz)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_issue_pending_invitation(uuid,text,text,text,uuid,uuid,uuid,text,boolean,jsonb,timestamptz)
  TO service_role;
REVOKE ALL ON FUNCTION public.wafy_activate_pending_invitation(uuid,uuid)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_activate_pending_invitation(uuid,uuid)
  TO service_role;

COMMIT;

     OR p_expires_at IS NULL OR p_expires_at <= pg_catalog.now()
     OR p_expires_at > pg_catalog.now() + interval '8 days'
     OR p_requires_password_setup IS NULL THEN
    RAISE EXCEPTION 'بيانات إصدار الدعوة غير صحيحة';
  END IF;

  IF p_invitation_type = 'branch_staff' THEN
    IF p_branch_id IS NULL THEN RAISE EXCEPTION 'بيانات دعوة الفرع غير صحيحة'; END IF;
    v_scope := 'branch_staff:' || p_branch_id::text || ':' || v_email;
  ELSIF p_invitation_type = 'business_owner' THEN
    v_scope := 'business_owner:' || v_email;
  ELSE
    RAISE EXCEPTION 'نوع الدعوة غير صحيح';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));

  IF p_invitation_type = 'branch_staff' THEN
    IF p_business_id IS NULL OR p_branch_id IS NULL OR p_role NOT IN ('manager','staff')
       OR p_business_payload IS NOT NULL THEN
      RAISE EXCEPTION 'بيانات دعوة الفرع غير صحيحة';
    END IF;
    PERFORM 1 FROM public.branches b WHERE b.id = p_branch_id
      AND b.business_id = p_business_id AND b.is_active = true FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير موجود أو غير نشط'; END IF;

    PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
    v_authorized := FOUND;
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm WHERE bm.business_id = p_business_id
        AND bm.user_id = p_invited_by AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND p_role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm WHERE bm.business_id = p_business_id
        AND bm.branch_id = p_branch_id AND bm.user_id = p_invited_by
        AND bm.is_active = true AND bm.role = 'manager' FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'ليس لديك صلاحية إصدار هذه الدعوة'; END IF;
    IF p_role = 'manager' THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm WHERE bm.business_id = p_business_id
          AND bm.user_id = p_invited_by AND bm.is_active = true AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر'; END IF;
    END IF;
    v_scope := 'branch_staff:' || p_branch_id::text || ':' || v_email;
  ELSIF p_invitation_type = 'business_owner' THEN
    IF p_business_id IS NOT NULL OR p_branch_id IS NOT NULL OR p_role IS NOT NULL
       OR pg_catalog.jsonb_typeof(p_business_payload) <> 'object'
       OR NULLIF(pg_catalog.btrim(p_business_payload ->> 'name'),'') IS NULL THEN
      RAISE EXCEPTION 'بيانات دعوة صاحب النشاط غير صحيحة';
    END IF;
    PERFORM 1 FROM public.platform_admins pa WHERE pa.user_id = p_invited_by FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'دعوات أصحاب الأنشطة متاحة لصاحب المنصة فقط'; END IF;
    v_scope := 'business_owner:' || v_email;
  ELSE
    RAISE EXCEPTION 'نوع الدعوة غير صحيح';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));
  -- Keep the previous delivered invitation valid until delivery of this replacement succeeds.
  INSERT INTO public.wafy_pending_invitations (
    id, invitation_type, email, token_hash, invited_by, business_id, branch_id,
    role, requires_password_setup, business_payload, expires_at
  ) VALUES (
    p_invitation_id, p_invitation_type, v_email, p_token_hash, p_invited_by, p_business_id,
    p_branch_id, p_role, p_requires_password_setup, p_business_payload, p_expires_at
  );
  RETURN p_invitation_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.wafy_activate_pending_invitation(
  p_invitation_id uuid,
  p_actor_id uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_invitation public.wafy_pending_invitations%ROWTYPE;
  v_authorized boolean := false;
  v_scope text;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN
    RAISE EXCEPTION 'Service role required';
  END IF;
  IF p_invitation_id IS NULL OR p_actor_id IS NULL THEN
    RAISE EXCEPTION 'بيانات تفعيل الدعوة غير صحيحة';
  END IF;

  SELECT i.* INTO v_invitation
  FROM public.wafy_pending_invitations i
  WHERE i.id = p_invitation_id
  FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  -- The recipient may have accepted immediately after opening the email,
  -- before this delivery-confirmation call reached the database.
  IF v_invitation.accepted_at IS NOT NULL THEN RETURN true; END IF;
  IF v_invitation.revoked_at IS NOT NULL OR v_invitation.expires_at <= pg_catalog.now() THEN
    RETURN false;
  END IF;
  IF v_invitation.delivery_confirmed_at IS NOT NULL THEN RETURN true; END IF;
  IF v_invitation.invited_by <> p_actor_id THEN
    RAISE EXCEPTION 'ليس لديك صلاحية تفعيل هذه الدعوة';
  END IF;

  IF v_invitation.invitation_type = 'branch_staff' THEN
    PERFORM 1 FROM public.branches b
    WHERE b.id = v_invitation.branch_id
      AND b.business_id = v_invitation.business_id
      AND b.is_active = true
    FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير موجود أو غير نشط'; END IF;

    PERFORM 1 FROM public.platform_admins pa
    WHERE pa.user_id = p_actor_id FOR SHARE;
    v_authorized := FOUND;
    IF NOT v_authorized THEN
      PERFORM 1 FROM public.business_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = p_actor_id AND bm.is_active = true
        AND bm.role IN ('owner','admin') FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized AND v_invitation.role = 'staff' THEN
      PERFORM 1 FROM public.branch_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.branch_id = v_invitation.branch_id
        AND bm.user_id = p_actor_id AND bm.is_active = true
        AND bm.role = 'manager' FOR SHARE;
      v_authorized := FOUND;
    END IF;
    IF NOT v_authorized THEN RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إضافة هذا الموظف'; END IF;
    IF v_invitation.role = 'manager' THEN
      v_authorized := false;
      PERFORM 1 FROM public.platform_admins pa
      WHERE pa.user_id = p_actor_id FOR SHARE;
      v_authorized := FOUND;
      IF NOT v_authorized THEN
        PERFORM 1 FROM public.business_members bm
        WHERE bm.business_id = v_invitation.business_id
          AND bm.user_id = p_actor_id AND bm.is_active = true
          AND bm.role IN ('owner','admin') FOR SHARE;
        v_authorized := FOUND;
      END IF;
      IF NOT v_authorized THEN RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر'; END IF;
    END IF;
    v_scope := 'branch_staff:' || v_invitation.branch_id::text || ':' || v_invitation.email;
  ELSIF v_invitation.invitation_type = 'business_owner' THEN
    PERFORM 1 FROM public.platform_admins pa
    WHERE pa.user_id = p_actor_id FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'دعوات أصحاب الأنشطة متاحة لصاحب المنصة فقط'; END IF;
    v_scope := 'business_owner:' || v_invitation.email;
  ELSE
    RAISE EXCEPTION 'نوع الدعوة غير صحيح';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_scope, 0));
  UPDATE public.wafy_pending_invitations
  SET revoked_at = pg_catalog.now()
  WHERE id <> v_invitation.id
    AND invitation_type = v_invitation.invitation_type
    AND email = v_invitation.email
    AND accepted_at IS NULL AND revoked_at IS NULL
    AND delivery_confirmed_at IS NOT NULL
    AND ((v_invitation.invitation_type = 'branch_staff' AND branch_id = v_invitation.branch_id)
      OR v_invitation.invitation_type = 'business_owner');

  UPDATE public.wafy_pending_invitations
  SET delivery_confirmed_at = pg_catalog.now()
  WHERE id = v_invitation.id
    AND delivery_confirmed_at IS NULL
    AND accepted_at IS NULL AND revoked_at IS NULL
    AND expires_at > pg_catalog.now();
  RETURN FOUND;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_accept_pending_invitation(uuid,text,uuid,text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_accept_pending_invitation(uuid,text,uuid,text)
  TO service_role;
REVOKE ALL ON FUNCTION public.wafy_issue_pending_invitation(uuid,text,text,text,uuid,uuid,uuid,text,boolean,jsonb,timestamptz)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_issue_pending_invitation(uuid,text,text,text,uuid,uuid,uuid,text,boolean,jsonb,timestamptz)
  TO service_role;
REVOKE ALL ON FUNCTION public.wafy_activate_pending_invitation(uuid,uuid)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_activate_pending_invitation(uuid,uuid)
  TO service_role;

COMMIT;

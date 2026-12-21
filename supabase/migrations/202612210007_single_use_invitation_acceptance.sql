-- WAFY: identity-bound, single-use invitation acceptance.
-- Issuance remains disabled until the matching server-side issuer is deployed.
BEGIN;

CREATE TABLE public.wafy_pending_invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  invitation_type text NOT NULL
    CHECK (invitation_type IN ('branch_staff', 'business_owner')),
  email text NOT NULL
    CHECK (email = pg_catalog.lower(pg_catalog.btrim(email))
      AND email ~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$'),
  token_hash text NOT NULL UNIQUE
    CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  invited_by uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  business_id uuid REFERENCES public.businesses(id) ON DELETE CASCADE,
  branch_id uuid,
  role text,
  business_payload jsonb,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  expires_at timestamptz NOT NULL DEFAULT (pg_catalog.now() + interval '7 days'),
  accepted_at timestamptz,
  accepted_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  revoked_at timestamptz,
  CONSTRAINT wafy_pending_invitation_expiry_check CHECK (expires_at > created_at),
  CONSTRAINT wafy_pending_invitation_acceptance_pair_check
    CHECK ((accepted_at IS NULL AND accepted_by IS NULL)
        OR (accepted_at IS NOT NULL AND accepted_by IS NOT NULL)),
  CONSTRAINT wafy_pending_invitation_branch_shape_check CHECK (
    (invitation_type = 'branch_staff'
      AND business_id IS NOT NULL
      AND branch_id IS NOT NULL
      AND role IS NOT NULL
      AND role IN ('manager', 'staff')
      AND business_payload IS NULL)
    OR
    (invitation_type = 'business_owner'
      AND business_id IS NULL
      AND branch_id IS NULL
      AND role IS NULL
      AND business_payload IS NOT NULL
      AND pg_catalog.jsonb_typeof(business_payload) = 'object')
  ),
  CONSTRAINT wafy_pending_invitation_branch_business_fk
    FOREIGN KEY (branch_id, business_id)
    REFERENCES public.branches(id, business_id)
    ON DELETE CASCADE
);

CREATE INDEX wafy_pending_invitations_email_pending_idx
  ON public.wafy_pending_invitations (email, expires_at)
  WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX wafy_pending_invitations_branch_pending_idx
  ON public.wafy_pending_invitations (branch_id, created_at DESC)
  WHERE invitation_type = 'branch_staff'
    AND accepted_at IS NULL AND revoked_at IS NULL;

CREATE UNIQUE INDEX wafy_pending_branch_invitation_unique
  ON public.wafy_pending_invitations (branch_id, email)
  WHERE invitation_type = 'branch_staff'
    AND accepted_at IS NULL AND revoked_at IS NULL;
CREATE UNIQUE INDEX wafy_pending_owner_invitation_unique
  ON public.wafy_pending_invitations (email)
  WHERE invitation_type = 'business_owner'
    AND accepted_at IS NULL AND revoked_at IS NULL;

ALTER TABLE public.wafy_pending_invitations ENABLE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON TABLE public.wafy_pending_invitations
  FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.wafy_pending_invitations
  TO service_role;

-- Only a trusted Edge Function may call this RPC using the service-role key.
-- It passes the authenticated user identity obtained from auth.getUser(); this
-- function independently confirms the account email is verified and matches.
CREATE OR REPLACE FUNCTION public.wafy_accept_pending_invitation(
  p_invitation_id uuid,
  p_token_hash text,
  p_user_id uuid,
  p_verified_email text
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
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN
    RAISE EXCEPTION 'Service role required';
  END IF;

  IF p_invitation_id IS NULL
     OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}
     OR NULLIF(pg_catalog.btrim(p_verified_email), '') IS NULL THEN
    RAISE EXCEPTION 'بيانات قبول الدعوة غير صحيحة';
  END IF;

  SELECT pg_catalog.lower(u.email)
    INTO v_user_email
  FROM auth.users u
  WHERE u.id = p_user_id
    AND COALESCE(u.email_confirmed_at, u.confirmed_at) IS NOT NULL;

  IF v_user_email IS NULL
     OR v_user_email <> pg_catalog.lower(pg_catalog.btrim(p_verified_email)) THEN
    RAISE EXCEPTION 'يجب تأكيد البريد الإلكتروني المطابق للدعوة أولاً';
  END IF;

  SELECT i.*
    INTO v_invitation
  FROM public.wafy_pending_invitations i
  WHERE i.id = p_invitation_id
    AND i.token_hash = p_token_hash
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'الدعوة غير موجودة أو أن رمزها غير صحيح';
  END IF;

  IF v_invitation.email <> v_user_email THEN
    RAISE EXCEPTION 'هذا الرابط مخصص لبريد إلكتروني آخر';
  END IF;
  IF v_invitation.accepted_at IS NOT NULL THEN
    RAISE EXCEPTION 'تم استخدام هذه الدعوة من قبل';
  END IF;
  IF v_invitation.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'تم إلغاء هذه الدعوة';
  END IF;
  IF v_invitation.expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'انتهت صلاحية هذه الدعوة';
  END IF;

  IF v_invitation.invitation_type = 'branch_staff' THEN
    -- Re-check that the inviter still has authority at acceptance time.
    IF NOT (
      EXISTS (
        SELECT 1 FROM public.platform_admins pa
        WHERE pa.user_id = v_invitation.invited_by
      )
      OR EXISTS (
        SELECT 1 FROM public.business_members bm
        WHERE bm.business_id = v_invitation.business_id
          AND bm.user_id = v_invitation.invited_by
          AND bm.is_active = true
          AND bm.role IN ('owner', 'admin')
      )
      OR (
        v_invitation.role = 'staff'
        AND EXISTS (
          SELECT 1 FROM public.branch_members manager
          WHERE manager.business_id = v_invitation.business_id
            AND manager.branch_id = v_invitation.branch_id
            AND manager.user_id = v_invitation.invited_by
            AND manager.role = 'manager'
            AND manager.is_active = true
        )
      )
    ) THEN
      RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إضافة هذا الموظف';
    END IF;

    IF v_invitation.role = 'manager'
       AND NOT (
         EXISTS (
           SELECT 1 FROM public.platform_admins pa
           WHERE pa.user_id = v_invitation.invited_by
         )
         OR EXISTS (
           SELECT 1 FROM public.business_members bm
           WHERE bm.business_id = v_invitation.business_id
             AND bm.user_id = v_invitation.invited_by
             AND bm.is_active = true
             AND bm.role IN ('owner', 'admin')
         )
       ) THEN
      RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر';
    END IF;

    IF NOT EXISTS (
      SELECT 1
      FROM public.branches b
      WHERE b.id = v_invitation.branch_id
        AND b.business_id = v_invitation.business_id
        AND b.is_active = true
    ) THEN
      RAISE EXCEPTION 'الفرع غير موجود أو غير نشط';
    END IF;

    IF EXISTS (
      SELECT 1
      FROM public.business_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = p_user_id
    ) THEN
      RAISE EXCEPTION 'هذا الحساب لديه عضوية عامة في النشاط ولا يمكن إضافته كموظف فرع';
    END IF;

    INSERT INTO public.branch_members AS existing_member
      (business_id, branch_id, user_id, role, is_active)
    VALUES
      (v_invitation.business_id, v_invitation.branch_id, p_user_id, v_invitation.role, true)
    ON CONFLICT (branch_id, user_id)
    DO UPDATE SET
      role = EXCLUDED.role,
      is_active = true
    WHERE existing_member.is_active = false;

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
      RAISE EXCEPTION 'هذا الحساب لديه عضوية نشطة بالفعل في الفرع';
    END IF;

    UPDATE public.wafy_pending_invitations
    SET accepted_at = pg_catalog.now(), accepted_by = p_user_id
    WHERE id = v_invitation.id;

    RETURN pg_catalog.jsonb_build_object(
      'success', true,
      'invitation_type', 'branch_staff',
      'business_id', v_invitation.business_id,
      'branch_id', v_invitation.branch_id,
      'membership_created', true
    );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.platform_admins pa
    WHERE pa.user_id = v_invitation.invited_by
  ) THEN
    RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إنشاء نشاط جديد';
  END IF;

  v_name := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'name'), '');
  v_category := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'category'), '');
  v_phone := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'phone'), '');
  v_business_email := NULLIF(pg_catalog.lower(pg_catalog.btrim(v_invitation.business_payload ->> 'email')), '');
  v_address := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'address'), '');

  IF v_name IS NULL OR pg_catalog.length(v_name) > 120
     OR COALESCE(pg_catalog.length(v_category), 0) > 80
     OR COALESCE(pg_catalog.length(v_address), 0) > 300
     OR (v_phone IS NOT NULL AND v_phone !~ '^[0-9]{11}$')
     OR (v_business_email IS NOT NULL
         AND v_business_email !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$') THEN
    RAISE EXCEPTION 'بيانات النشاط المحفوظة في الدعوة غير صالحة';
  END IF;

  INSERT INTO public.businesses
    (name, category, status, business_type, address, phone, email)
  VALUES
    (v_name, v_category, 'active', v_category, v_address, v_phone, v_business_email)
  RETURNING id INTO v_business_id;

  INSERT INTO public.business_members (business_id, user_id, role, is_active)
  VALUES (v_business_id, p_user_id, 'owner', true);

  UPDATE public.wafy_pending_invitations
  SET accepted_at = pg_catalog.now(), accepted_by = p_user_id
  WHERE id = v_invitation.id;

  RETURN pg_catalog.jsonb_build_object(
    'success', true,
    'invitation_type', 'business_owner',
    'business_id', v_business_id,
    'membership_created', true
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_accept_pending_invitation(uuid, text, uuid, text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_accept_pending_invitation(uuid, text, uuid, text)
  TO service_role;

COMMIT;

     OR p_user_id IS NULL
     OR NULLIF(pg_catalog.btrim(p_verified_email), '') IS NULL THEN
    RAISE EXCEPTION 'بيانات قبول الدعوة غير صحيحة';
  END IF;

  SELECT pg_catalog.lower(u.email)
    INTO v_user_email
  FROM auth.users u
  WHERE u.id = p_user_id
    AND COALESCE(u.email_confirmed_at, u.confirmed_at) IS NOT NULL;

  IF v_user_email IS NULL
     OR v_user_email <> pg_catalog.lower(pg_catalog.btrim(p_verified_email)) THEN
    RAISE EXCEPTION 'يجب تأكيد البريد الإلكتروني المطابق للدعوة أولاً';
  END IF;

  SELECT i.*
    INTO v_invitation
  FROM public.wafy_pending_invitations i
  WHERE i.token_hash = p_token_hash
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'الدعوة غير موجودة أو أن رمزها غير صحيح';
  END IF;

  IF v_invitation.email <> v_user_email THEN
    RAISE EXCEPTION 'هذا الرابط مخصص لبريد إلكتروني آخر';
  END IF;
  IF v_invitation.accepted_at IS NOT NULL THEN
    RAISE EXCEPTION 'تم استخدام هذه الدعوة من قبل';
  END IF;
  IF v_invitation.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'تم إلغاء هذه الدعوة';
  END IF;
  IF v_invitation.expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'انتهت صلاحية هذه الدعوة';
  END IF;

  IF v_invitation.invitation_type = 'branch_staff' THEN
    -- Re-check that the inviter still has authority at acceptance time.
    IF NOT (
      EXISTS (
        SELECT 1 FROM public.platform_admins pa
        WHERE pa.user_id = v_invitation.invited_by
      )
      OR EXISTS (
        SELECT 1 FROM public.business_members bm
        WHERE bm.business_id = v_invitation.business_id
          AND bm.user_id = v_invitation.invited_by
          AND bm.is_active = true
          AND bm.role IN ('owner', 'admin')
      )
      OR (
        v_invitation.role = 'staff'
        AND EXISTS (
          SELECT 1 FROM public.branch_members manager
          WHERE manager.business_id = v_invitation.business_id
            AND manager.branch_id = v_invitation.branch_id
            AND manager.user_id = v_invitation.invited_by
            AND manager.role = 'manager'
            AND manager.is_active = true
        )
      )
    ) THEN
      RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إضافة هذا الموظف';
    END IF;

    IF v_invitation.role = 'manager'
       AND NOT (
         EXISTS (
           SELECT 1 FROM public.platform_admins pa
           WHERE pa.user_id = v_invitation.invited_by
         )
         OR EXISTS (
           SELECT 1 FROM public.business_members bm
           WHERE bm.business_id = v_invitation.business_id
             AND bm.user_id = v_invitation.invited_by
             AND bm.is_active = true
             AND bm.role IN ('owner', 'admin')
         )
       ) THEN
      RAISE EXCEPTION 'مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر';
    END IF;

    IF NOT EXISTS (
      SELECT 1
      FROM public.branches b
      WHERE b.id = v_invitation.branch_id
        AND b.business_id = v_invitation.business_id
        AND b.is_active = true
    ) THEN
      RAISE EXCEPTION 'الفرع غير موجود أو غير نشط';
    END IF;

    IF EXISTS (
      SELECT 1
      FROM public.business_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = p_user_id
    ) THEN
      RAISE EXCEPTION 'هذا الحساب لديه عضوية عامة في النشاط ولا يمكن إضافته كموظف فرع';
    END IF;

    INSERT INTO public.branch_members AS existing_member
      (business_id, branch_id, user_id, role, is_active)
    VALUES
      (v_invitation.business_id, v_invitation.branch_id, p_user_id, v_invitation.role, true)
    ON CONFLICT (branch_id, user_id)
    DO UPDATE SET
      role = EXCLUDED.role,
      is_active = true
    WHERE existing_member.is_active = false;

    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
      RAISE EXCEPTION 'هذا الحساب لديه عضوية نشطة بالفعل في الفرع';
    END IF;

    UPDATE public.wafy_pending_invitations
    SET accepted_at = pg_catalog.now(), accepted_by = p_user_id
    WHERE id = v_invitation.id;

    RETURN pg_catalog.jsonb_build_object(
      'success', true,
      'invitation_type', 'branch_staff',
      'business_id', v_invitation.business_id,
      'branch_id', v_invitation.branch_id,
      'membership_created', true
    );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.platform_admins pa
    WHERE pa.user_id = v_invitation.invited_by
  ) THEN
    RAISE EXCEPTION 'لم تعد لدى مرسل الدعوة صلاحية إنشاء نشاط جديد';
  END IF;

  v_name := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'name'), '');
  v_category := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'category'), '');
  v_phone := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'phone'), '');
  v_business_email := NULLIF(pg_catalog.lower(pg_catalog.btrim(v_invitation.business_payload ->> 'email')), '');
  v_address := NULLIF(pg_catalog.btrim(v_invitation.business_payload ->> 'address'), '');

  IF v_name IS NULL OR pg_catalog.length(v_name) > 120
     OR COALESCE(pg_catalog.length(v_category), 0) > 80
     OR COALESCE(pg_catalog.length(v_address), 0) > 300
     OR (v_phone IS NOT NULL AND v_phone !~ '^[0-9]{11}$')
     OR (v_business_email IS NOT NULL
         AND v_business_email !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$') THEN
    RAISE EXCEPTION 'بيانات النشاط المحفوظة في الدعوة غير صالحة';
  END IF;

  INSERT INTO public.businesses
    (name, category, status, business_type, address, phone, email)
  VALUES
    (v_name, v_category, 'active', v_category, v_address, v_phone, v_business_email)
  RETURNING id INTO v_business_id;

  INSERT INTO public.business_members (business_id, user_id, role, is_active)
  VALUES (v_business_id, p_user_id, 'owner', true);

  UPDATE public.wafy_pending_invitations
  SET accepted_at = pg_catalog.now(), accepted_by = p_user_id
  WHERE id = v_invitation.id;

  RETURN pg_catalog.jsonb_build_object(
    'success', true,
    'invitation_type', 'business_owner',
    'business_id', v_business_id,
    'membership_created', true
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_accept_pending_invitation(uuid, text, uuid, text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_accept_pending_invitation(uuid, text, uuid, text)
  TO service_role;

COMMIT;

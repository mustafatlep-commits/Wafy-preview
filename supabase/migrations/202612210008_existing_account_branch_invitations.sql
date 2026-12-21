-- Existing confirmed WAFY accounts must explicitly accept branch membership
-- from their own authenticated session; inviters cannot enroll them directly.
BEGIN;

CREATE TABLE IF NOT EXISTS public.wafy_branch_invitations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  business_id uuid NOT NULL,
  branch_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  invited_email text NOT NULL,
  role text NOT NULL CHECK (role IN ('manager','staff')),
  invited_by uuid NOT NULL REFERENCES auth.users(id),
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','accepted','revoked','expired')),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  expires_at timestamptz NOT NULL DEFAULT (pg_catalog.now() + interval '7 days'),
  accepted_at timestamptz,
  CONSTRAINT wafy_branch_invitation_branch_fk
    FOREIGN KEY (branch_id,business_id)
    REFERENCES public.branches(id,business_id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS wafy_branch_invitation_pending_unique
  ON public.wafy_branch_invitations(branch_id,user_id)
  WHERE status='pending';
CREATE INDEX IF NOT EXISTS wafy_branch_invitations_user_pending_idx
  ON public.wafy_branch_invitations(user_id,expires_at)
  WHERE status='pending';

ALTER TABLE public.wafy_branch_invitations ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.wafy_branch_invitations FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE ON TABLE public.wafy_branch_invitations TO service_role;

CREATE OR REPLACE FUNCTION public.wafy_list_my_branch_invitations()
RETURNS TABLE(
  invitation_id uuid,
  business_name text,
  branch_name text,
  role text,
  expires_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT i.id, b.name, br.name, i.role, i.expires_at
  FROM public.wafy_branch_invitations i
  JOIN public.businesses b ON b.id=i.business_id
  JOIN public.branches br ON br.id=i.branch_id AND br.business_id=i.business_id
  JOIN auth.users u ON u.id=i.user_id
  WHERE i.user_id=auth.uid()
    AND pg_catalog.lower(pg_catalog.btrim(i.invited_email))=
        pg_catalog.lower(pg_catalog.btrim(u.email))
    AND i.status='pending'
    AND i.expires_at > pg_catalog.now()
    AND br.is_active=true
  ORDER BY i.created_at DESC;
$function$;

CREATE OR REPLACE FUNCTION public.wafy_accept_branch_invitation(p_invitation_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_user_id uuid;
  v_user_email text;
  v_confirmed boolean;
  v_invitation public.wafy_branch_invitations%ROWTYPE;
  v_member_id uuid;
BEGIN
  v_user_id := auth.uid();
  IF v_user_id IS NULL OR p_invitation_id IS NULL THEN
    RAISE EXCEPTION 'يجب تسجيل الدخول بحساب صاحب الدعوة';
  END IF;

  SELECT u.email,
         (u.email_confirmed_at IS NOT NULL OR u.confirmed_at IS NOT NULL)
    INTO v_user_email, v_confirmed
  FROM auth.users u WHERE u.id=v_user_id;
  IF NOT FOUND OR NOT COALESCE(v_confirmed,false) OR v_user_email IS NULL THEN
    RAISE EXCEPTION 'يجب تأكيد البريد الإلكتروني قبل قبول دعوة الفرع';
  END IF;

  SELECT * INTO v_invitation
  FROM public.wafy_branch_invitations i
  WHERE i.id=p_invitation_id
    AND i.user_id=v_user_id
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'الدعوة غير موجودة لهذا الحساب'; END IF;
  IF v_invitation.status <> 'pending' OR v_invitation.expires_at <= pg_catalog.now() THEN
    RAISE EXCEPTION 'انتهت صلاحية الدعوة أو تم استخدامها من قبل';
  END IF;
  IF pg_catalog.lower(pg_catalog.btrim(v_invitation.invited_email)) <>
     pg_catalog.lower(pg_catalog.btrim(v_user_email)) THEN
    RAISE EXCEPTION 'البريد المسجل لا يطابق البريد المدعو';
  END IF;
  PERFORM 1 FROM public.branches br
  WHERE br.id=v_invitation.branch_id
    AND br.business_id=v_invitation.business_id
    AND br.is_active=true
  FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'الفرع غير نشط'; END IF;
  IF EXISTS (
    SELECT 1 FROM public.business_members bm
    WHERE bm.business_id=v_invitation.business_id
      AND bm.user_id=v_user_id
  ) THEN
    RAISE EXCEPTION 'لديك بالفعل صلاحية عامة في هذا النشاط؛ لا يمكن قبول عضوية فرع';
  END IF;

  -- Lock current inviter membership rows while validating them. A concurrent
  -- deactivation/role change is serialized after this acceptance transaction.
  PERFORM 1 FROM public.platform_admins pa
  WHERE pa.user_id=v_invitation.invited_by
  FOR SHARE;
  PERFORM 1 FROM public.business_members bm
  WHERE bm.business_id=v_invitation.business_id
    AND bm.user_id=v_invitation.invited_by
    AND bm.is_active=true AND bm.role IN ('owner','admin')
  FOR SHARE;
  PERFORM 1 FROM public.branch_members inviter
  WHERE inviter.business_id=v_invitation.business_id
    AND inviter.branch_id=v_invitation.branch_id
    AND inviter.user_id=v_invitation.invited_by
    AND inviter.role='manager' AND inviter.is_active=true
  FOR SHARE;

  -- Revalidate the inviter at acceptance time so a removed manager or
  -- deactivated business admin cannot leave a still-usable stale invitation.
  IF NOT (
    EXISTS (
      SELECT 1 FROM public.platform_admins pa
      WHERE pa.user_id=v_invitation.invited_by
    )
    OR EXISTS (
      SELECT 1 FROM public.business_members bm
      WHERE bm.business_id=v_invitation.business_id
        AND bm.user_id=v_invitation.invited_by
        AND bm.is_active=true
        AND bm.role IN ('owner','admin')
    )
    OR (
      v_invitation.role='staff'
      AND EXISTS (
        SELECT 1 FROM public.branch_members inviter
        JOIN public.branches inviter_branch
          ON inviter_branch.id=inviter.branch_id
         AND inviter_branch.business_id=inviter.business_id
        WHERE inviter.business_id=v_invitation.business_id
          AND inviter.branch_id=v_invitation.branch_id
          AND inviter.user_id=v_invitation.invited_by
          AND inviter.role='manager'
          AND inviter.is_active=true
          AND inviter_branch.is_active=true
      )
    )
  ) THEN
    RAISE EXCEPTION 'لم يعد لدى مُرسل الدعوة صلاحية إدارة هذا الفرع';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(v_invitation.branch_id::text),
    pg_catalog.hashtext(v_user_id::text)
  );

  -- Do not overwrite a membership that may have been created or changed
  -- after the invitation was issued. A concurrent assignment must be
  -- reconciled by an authorized manager instead of silently changing roles.
  IF EXISTS (
    SELECT 1 FROM public.branch_members bm
    WHERE bm.branch_id=v_invitation.branch_id
      AND bm.business_id=v_invitation.business_id
      AND bm.user_id=v_user_id
  ) THEN
    RAISE EXCEPTION 'لديك عضوية حالية في هذا الفرع؛ اطلب من المسؤول مراجعة الدور الحالي';
  END IF;

  INSERT INTO public.branch_members(business_id,branch_id,user_id,role,is_active)
  VALUES(v_invitation.business_id,v_invitation.branch_id,v_user_id,v_invitation.role,true)
  RETURNING id INTO v_member_id;

  UPDATE public.wafy_branch_invitations
  SET status='accepted',accepted_at=pg_catalog.now()
  WHERE id=v_invitation.id;

  RETURN pg_catalog.jsonb_build_object(
    'success',true,'membership_id',v_member_id,'branch_id',v_invitation.branch_id
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_list_my_branch_invitations() FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.wafy_accept_branch_invitation(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_list_my_branch_invitations() TO authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_accept_branch_invitation(uuid) TO authenticated;

COMMIT;

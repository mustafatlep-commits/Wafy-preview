-- Make invitation revocation atomic with acceptance and role changes.
BEGIN;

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
  v_platform boolean;
  v_business_admin boolean;
  v_branch_manager boolean;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN
    RAISE EXCEPTION 'Service role required';
  END IF;
  IF p_invitation_id IS NULL OR p_actor_id IS NULL THEN
    RAISE EXCEPTION 'بيانات إلغاء الدعوة غير صحيحة';
  END IF;

  SELECT i.* INTO v_invitation
  FROM public.wafy_pending_invitations i
  WHERE i.id = p_invitation_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN false;
  END IF;
  IF v_invitation.accepted_at IS NOT NULL OR v_invitation.revoked_at IS NOT NULL
     OR v_invitation.expires_at <= pg_catalog.now() THEN
    RETURN false;
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM public.platform_admins pa WHERE pa.user_id = p_actor_id
  ) INTO v_platform;

  IF v_invitation.invitation_type = 'business_owner' THEN
    IF NOT v_platform THEN
      RAISE EXCEPTION 'دعوات أصحاب الأنشطة لا يلغيها إلا صاحب المنصة';
    END IF;
  ELSE
    SELECT EXISTS (
      SELECT 1 FROM public.business_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.user_id = p_actor_id
        AND bm.is_active = true
        AND bm.role IN ('owner', 'admin')
    ) INTO v_business_admin;

    SELECT EXISTS (
      SELECT 1 FROM public.branch_members bm
      WHERE bm.business_id = v_invitation.business_id
        AND bm.branch_id = v_invitation.branch_id
        AND bm.user_id = p_actor_id
        AND bm.is_active = true
        AND bm.role = 'manager'
    ) INTO v_branch_manager;

    IF NOT v_platform AND NOT v_business_admin
       AND NOT (v_branch_manager AND v_invitation.role = 'staff') THEN
      RAISE EXCEPTION 'ليس لديك صلاحية إلغاء هذه الدعوة';
    END IF;
  END IF;

  UPDATE public.wafy_pending_invitations
  SET revoked_at = pg_catalog.now()
  WHERE id = v_invitation.id
    AND accepted_at IS NULL
    AND revoked_at IS NULL
    AND expires_at > pg_catalog.now();

  RETURN FOUND;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_revoke_pending_invitation(uuid, uuid)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_revoke_pending_invitation(uuid, uuid)
  TO service_role;

COMMIT;

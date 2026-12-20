-- WAFY: secure branch-scoped staff, operations, and history.
-- Draft migration for review only. Do not run until the matching frontend/invitation flow is ready.
BEGIN;

-- RLS does not protect TRUNCATE, and table-level TRIGGER/REFERENCES/MAINTAIN
-- grants are not needed by the browser clients. Revoke these broad grants
-- explicitly because earlier project grants included them for anon/authenticated.
REVOKE TRUNCATE, REFERENCES, TRIGGER, MAINTAIN
ON TABLE
  public.branches,
  public.business_members,
  public.customers,
  public.loyalty_accounts,
  public.point_transactions,
  public.reward_redemptions,
  public.rewards,
  public.business_point_rules
FROM PUBLIC, anon, authenticated;

-- Branches are deactivated, not physically deleted, through the application.
REVOKE DELETE ON TABLE public.branches FROM PUBLIC, anon, authenticated;

-- Branch-only manager/staff access must not remain in business_members,
-- whose existing RLS policies grant business-wide access. Abort this transaction
-- if legacy rows still need an explicit branch assignment and conversion.
DO $wafy_preflight$
DECLARE
  v_legacy_count bigint;
BEGIN
  SELECT count(*) INTO v_legacy_count
  FROM public.business_members
  WHERE role IN ('manager', 'staff');

  IF v_legacy_count > 0 THEN
    RAISE EXCEPTION
      'Branch migration blocked: % legacy business-wide manager/staff memberships must be reviewed and converted to branch_members first',
      v_legacy_count;
  END IF;
END;
$wafy_preflight$;

-- The composite unique key already exists in production as branches_id_business_id_key.
-- Do not create a duplicate constraint.

-- 1) Branch membership: users can hold a different role in each branch.
CREATE TABLE public.branch_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  business_id uuid NOT NULL,
  branch_id uuid NOT NULL,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role text NOT NULL CHECK (role IN ('manager', 'staff')),
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT branch_members_branch_business_fk
    FOREIGN KEY (branch_id, business_id)
    REFERENCES public.branches(id, business_id)
    ON DELETE CASCADE,
  CONSTRAINT branch_members_branch_user_unique UNIQUE (branch_id, user_id)
);

CREATE INDEX branch_members_business_user_idx
  ON public.branch_members (business_id, user_id);
CREATE INDEX branch_members_user_active_idx
  ON public.branch_members (user_id, is_active);
CREATE INDEX branch_members_branch_active_idx
  ON public.branch_members (branch_id, is_active);

-- A user must never hold business-wide and branch-only access to the same
-- business. Enforce this in both directions, including writes outside the RPC.
CREATE OR REPLACE FUNCTION public.wafy_prevent_dual_business_branch_membership()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
BEGIN
  IF NEW.business_id IS NULL OR NEW.user_id IS NULL THEN
    RETURN NEW;
  END IF;

  -- Serialize cross-table membership changes for this business/user pair.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(NEW.business_id::text),
    pg_catalog.hashtext(NEW.user_id::text)
  );

  IF TG_TABLE_NAME = 'branch_members' THEN
    IF EXISTS (
      SELECT 1 FROM public.business_members bm
      WHERE bm.business_id = NEW.business_id
        AND bm.user_id = NEW.user_id
    ) THEN
      RAISE EXCEPTION 'لا يمكن الجمع بين صلاحية النشاط العامة وصلاحية موظف الفرع لنفس النشاط';
    END IF;
  ELSE
    IF NEW.role IN ('manager', 'staff') THEN
      RAISE EXCEPTION 'أدوار manager/staff يجب أن تكون داخل branch_members؛ business_members مخصص لصاحب النشاط والإدارة العامة فقط';
    END IF;
    IF EXISTS (
      SELECT 1 FROM public.branch_members bm
      WHERE bm.business_id = NEW.business_id
        AND bm.user_id = NEW.user_id
    ) THEN
      RAISE EXCEPTION 'هذا المستخدم لديه صلاحية فرع في النشاط؛ لا يمكن منحه عضوية عامة';
    END IF;
  END IF;

  RETURN NEW;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_prevent_dual_business_branch_membership() FROM PUBLIC, anon, authenticated;
DROP TRIGGER IF EXISTS wafy_prevent_dual_membership_branch ON public.branch_members;
CREATE TRIGGER wafy_prevent_dual_membership_branch
BEFORE INSERT OR UPDATE OF business_id, user_id ON public.branch_members
FOR EACH ROW
EXECUTE FUNCTION public.wafy_prevent_dual_business_branch_membership();

DROP TRIGGER IF EXISTS wafy_prevent_dual_membership_business ON public.business_members;
CREATE TRIGGER wafy_prevent_dual_membership_business
BEFORE INSERT OR UPDATE OF business_id, user_id, role ON public.business_members
FOR EACH ROW
EXECUTE FUNCTION public.wafy_prevent_dual_business_branch_membership();

ALTER TABLE public.branch_members ENABLE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON TABLE public.branch_members FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.branch_members TO authenticated;
-- The server-side invitation Edge Function needs only to inspect membership state.
GRANT SELECT ON TABLE public.branch_members TO service_role;

-- Helpers run as the table owner and expose only boolean authorization decisions.
CREATE OR REPLACE FUNCTION public.wafy_is_assigned_branch(
  p_business_id uuid,
  p_branch_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT auth.uid() IS NOT NULL AND EXISTS (
    SELECT 1
    FROM public.branch_members bm
    JOIN public.branches b
      ON b.id = bm.branch_id AND b.business_id = bm.business_id
    WHERE bm.business_id = p_business_id
      AND bm.branch_id = p_branch_id
      AND bm.user_id = auth.uid()
      AND bm.is_active = true
      AND b.is_active = true
  );
$function$;

CREATE OR REPLACE FUNCTION public.wafy_is_branch_business_member(p_business_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT auth.uid() IS NOT NULL AND EXISTS (
    SELECT 1
    FROM public.branch_members bm
    JOIN public.branches b
      ON b.id = bm.branch_id AND b.business_id = bm.business_id
    WHERE bm.business_id = p_business_id
      AND bm.user_id = auth.uid()
      AND bm.is_active = true
      AND b.is_active = true
  );
$function$;

-- Branch staff can operate in their branch, but only branch managers
-- can read branch-level reports and transaction/redemption history.
CREATE OR REPLACE FUNCTION public.wafy_is_assigned_branch_manager(
  p_business_id uuid,
  p_branch_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT auth.uid() IS NOT NULL AND EXISTS (
    SELECT 1
    FROM public.branch_members bm
    JOIN public.branches b
      ON b.id = bm.branch_id AND b.business_id = bm.business_id
    WHERE bm.business_id = p_business_id
      AND bm.branch_id = p_branch_id
      AND bm.user_id = auth.uid()
      AND bm.role = 'manager'
      AND bm.is_active = true
      AND b.is_active = true
  );
$function$;

CREATE OR REPLACE FUNCTION public.wafy_has_branch_access(
  p_business_id uuid,
  p_branch_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT
    COALESCE(public.is_platform_admin(), false)
    OR public.has_business_role(
      p_business_id,
      ARRAY['owner','admin']::text[]
    )
    OR public.wafy_is_assigned_branch(p_business_id, p_branch_id);
$function$;

CREATE OR REPLACE FUNCTION public.wafy_can_manage_branch_members(p_branch_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $function$
  SELECT
    COALESCE(public.is_platform_admin(), false)
    OR EXISTS (
      SELECT 1
      FROM public.branches b
      JOIN public.business_members bm ON bm.business_id = b.business_id
      WHERE b.id = p_branch_id
        AND bm.user_id = auth.uid()
        AND bm.is_active = true
        AND bm.role IN ('owner', 'admin')
    )
    OR EXISTS (
      SELECT 1
      FROM public.branch_members own
      JOIN public.branches b
        ON b.id = own.branch_id AND b.business_id = own.business_id
      WHERE own.branch_id = p_branch_id
        AND own.user_id = auth.uid()
        AND own.is_active = true
        AND own.role = 'manager'
        AND b.is_active = true
    );
$function$;

REVOKE ALL ON FUNCTION public.wafy_is_assigned_branch(uuid, uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.wafy_is_branch_business_member(uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.wafy_is_assigned_branch_manager(uuid, uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_is_assigned_branch_manager(uuid, uuid) TO authenticated;
REVOKE ALL ON FUNCTION public.wafy_has_branch_access(uuid, uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.wafy_can_manage_branch_members(uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_is_assigned_branch(uuid, uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_is_branch_business_member(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_has_branch_access(uuid, uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_can_manage_branch_members(uuid) TO authenticated;

-- Membership reads are scoped; all writes go through the guarded RPC below.
DROP POLICY IF EXISTS branch_members_read ON public.branch_members;
CREATE POLICY branch_members_read
ON public.branch_members
FOR SELECT TO authenticated
USING (
  user_id = (SELECT auth.uid())
  OR public.wafy_can_manage_branch_members(branch_id)
);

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

  -- Hold the caller's manager membership stable while authorizing this change.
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

  IF NOT EXISTS (SELECT 1 FROM auth.users u WHERE u.id = p_user_id) THEN
    RAISE EXCEPTION 'حساب المستخدم غير موجود؛ يجب إرسال دعوة آمنة أولاً';
  END IF;

  -- Never attach a branch-only account to business_members: that table grants
  -- business-wide access under the existing RLS policies.
  IF EXISTS (
    SELECT 1 FROM public.business_members target
    WHERE target.business_id = v_business_id
      AND target.user_id = p_user_id
  ) THEN
    RAISE EXCEPTION 'هذا المستخدم لديه سجل عضوية عامة في النشاط؛ لا تضفه كموظف فرع';
  END IF;

  -- Serialize concurrent changes to the same branch/user assignment.
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(p_branch_id::text),
    pg_catalog.hashtext(p_user_id::text)
  );

  SELECT bm.role INTO v_existing_role
  FROM public.branch_members bm
  WHERE bm.branch_id = p_branch_id AND bm.user_id = p_user_id
  FOR UPDATE;

  -- A branch manager may only add/update/deactivate staff, never managers or themselves.
  IF NOT (v_is_platform_admin OR v_is_business_admin) THEN
    IF p_role <> 'staff' OR p_user_id = auth.uid()
       OR v_existing_role = 'manager'
       OR EXISTS (
         SELECT 1 FROM public.business_members target
         WHERE target.business_id = v_business_id
           AND target.user_id = p_user_id
           AND target.is_active = true
           AND target.role IN ('owner', 'admin')
       ) THEN
      RAISE EXCEPTION 'مسؤول الفرع يستطيع إدارة موظفي فرعه فقط ولا يمكنه منح صلاحية مسؤول';
    END IF;
  END IF;

  INSERT INTO public.branch_members (business_id, branch_id, user_id, role, is_active)
  VALUES (v_business_id, p_branch_id, p_user_id, p_role, p_is_active)
  ON CONFLICT (branch_id, user_id)
  DO UPDATE SET role = EXCLUDED.role, is_active = EXCLUDED.is_active
  RETURNING id INTO v_member_id;

  RETURN jsonb_build_object('success', true, 'membership_id', v_member_id);
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_manage_branch_member(uuid, uuid, text, boolean) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_manage_branch_member(uuid, uuid, text, boolean) TO authenticated;

-- 2) Add nullable branch attribution. Historical rows remain NULL and are not guessed.
ALTER TABLE public.point_transactions
  ADD COLUMN branch_id uuid;
ALTER TABLE public.reward_redemptions
  ADD COLUMN branch_id uuid;

ALTER TABLE public.point_transactions
  ADD CONSTRAINT point_transactions_branch_business_fk
  FOREIGN KEY (branch_id, business_id)
  REFERENCES public.branches(id, business_id)
  ON DELETE RESTRICT;
ALTER TABLE public.reward_redemptions
  ADD CONSTRAINT reward_redemptions_branch_business_fk
  FOREIGN KEY (branch_id, business_id)
  REFERENCES public.branches(id, business_id)
  ON DELETE RESTRICT;

CREATE INDEX point_transactions_business_branch_created_idx
  ON public.point_transactions (business_id, branch_id, created_at DESC);
CREATE INDEX reward_redemptions_business_branch_created_idx
  ON public.reward_redemptions (business_id, branch_id, created_at DESC);

-- 3) Keep the existing increase trigger, but capture a validated branch context
-- set only inside the branch-aware points RPC.
CREATE OR REPLACE FUNCTION public.wafy_log_points_increase()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_branch_setting text;
  v_branch_id uuid;
  v_description text;
BEGIN
  IF NEW.points_balance > OLD.points_balance THEN
    IF auth.uid() IS NULL THEN
      RAISE EXCEPTION 'يجب تسجيل الدخول لتسجيل إضافة النقاط';
    END IF;

    v_branch_setting := nullif(current_setting('wafy.branch_id', true), '');
    v_description := COALESCE(
      NULLIF(current_setting('wafy.transaction_description', true), ''),
      'إضافة نقاط'
    );
    IF v_branch_setting IS NOT NULL THEN
      v_branch_id := v_branch_setting::uuid;
      IF NOT EXISTS (
        SELECT 1 FROM public.branches b
        WHERE b.id = v_branch_id
          AND b.business_id = NEW.business_id
          AND b.is_active = true
      ) THEN
        RAISE EXCEPTION 'الفرع المحدد غير صالح لهذا النشاط';
      END IF;
    END IF;

    INSERT INTO public.point_transactions (
      business_id, branch_id, loyalty_account_id, points,
      transaction_type, description, created_by
    )
    VALUES (
      NEW.business_id, v_branch_id, NEW.id,
      NEW.points_balance - OLD.points_balance,
      'earn', v_description, auth.uid()
    );
  END IF;

  RETURN NEW;
END;
$function$;

-- This function is invoked only by the table trigger, never directly by clients.
REVOKE ALL ON FUNCTION public.wafy_log_points_increase() FROM PUBLIC, anon, authenticated;

-- 4) Branch-aware points RPC. The legacy RPC remains business-member-only;
-- branch-only users cannot use it because they are not business_members.
CREATE OR REPLACE FUNCTION public.wafy_adjust_points_for_branch(
  p_business_id uuid,
  p_branch_id uuid,
  p_loyalty_account_id uuid,
  p_points integer,
  p_description text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_balance integer;
  v_new_balance integer;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  -- This branch operation is for earning points only. Any deduction or
  -- manual adjustment must use a separately authorized business-admin flow.
  IF p_points IS NULL OR p_points <= 0 THEN
    RAISE EXCEPTION 'Points to add must be a positive integer';
  END IF;
  IF NOT public.wafy_has_branch_access(p_business_id, p_branch_id) THEN
    RAISE EXCEPTION 'Not authorized for this branch';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.branches b
    WHERE b.id = p_branch_id AND b.business_id = p_business_id AND b.is_active = true
  ) THEN
    RAISE EXCEPTION 'Branch not found or inactive';
  END IF;

  SELECT la.points_balance INTO v_balance
  FROM public.loyalty_accounts la
  JOIN public.customers c
    ON c.id = la.customer_id AND c.business_id = la.business_id
  WHERE la.id = p_loyalty_account_id
    AND la.business_id = p_business_id
    AND c.archived_at IS NULL
  FOR UPDATE OF la;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Loyalty account not found';
  END IF;

  IF v_balance::bigint + p_points::bigint < 0
     OR v_balance::bigint + p_points::bigint > 2147483647 THEN
    RAISE EXCEPTION 'Invalid resulting points balance';
  END IF;
  v_new_balance := (v_balance::bigint + p_points::bigint)::integer;

  PERFORM set_config('wafy.branch_id', p_branch_id::text, true);
  PERFORM set_config(
    'wafy.transaction_description',
    pg_catalog.left(
      COALESCE(NULLIF(pg_catalog.btrim(p_description), ''), 'إضافة نقاط'),
      500
    ),
    true
  );

  UPDATE public.loyalty_accounts
  SET points_balance = v_new_balance
  WHERE id = p_loyalty_account_id AND business_id = p_business_id;

  RETURN jsonb_build_object('success', true, 'new_balance', v_new_balance);
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_adjust_points_for_branch(uuid, uuid, uuid, integer, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_adjust_points_for_branch(uuid, uuid, uuid, integer, text) TO authenticated;

-- 5) Branch-aware reward redemption. Balance remains shared across all branches.
CREATE OR REPLACE FUNCTION public.wafy_redeem_reward_for_branch(
  p_business_id uuid,
  p_branch_id uuid,
  p_loyalty_account_id uuid,
  p_reward_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_balance integer;
  v_cost integer;
  v_reward_name text;
  v_new_balance integer;
  v_redemption_id uuid;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'يجب تسجيل الدخول أولاً';
  END IF;
  IF NOT public.wafy_has_branch_access(p_business_id, p_branch_id) THEN
    RAISE EXCEPTION 'ليست لديك صلاحية تنفيذ الاستبدال لهذا الفرع';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.branches b
    WHERE b.id = p_branch_id AND b.business_id = p_business_id AND b.is_active = true
  ) THEN
    RAISE EXCEPTION 'الفرع غير موجود أو غير نشط';
  END IF;

  SELECT la.points_balance INTO v_balance
  FROM public.loyalty_accounts la
  JOIN public.customers c
    ON c.id = la.customer_id AND c.business_id = la.business_id
  WHERE la.id = p_loyalty_account_id
    AND la.business_id = p_business_id
    AND c.archived_at IS NULL
  FOR UPDATE OF la;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'حساب الولاء غير موجود لهذا النشاط';
  END IF;

  SELECT rw.points_required, rw.name INTO v_cost, v_reward_name
  FROM public.rewards rw
  WHERE rw.id = p_reward_id
    AND rw.business_id = p_business_id
    AND rw.is_active = true;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'المكافأة غير موجودة أو غير مفعلة';
  END IF;
  IF v_cost IS NULL OR v_cost <= 0 THEN
    RAISE EXCEPTION 'تكلفة المكافأة غير صحيحة';
  END IF;
  IF v_balance < v_cost THEN
    RAISE EXCEPTION 'رصيد النقاط غير كافٍ';
  END IF;

  v_new_balance := v_balance - v_cost;
  PERFORM set_config('wafy.branch_id', p_branch_id::text, true);

  UPDATE public.loyalty_accounts
  SET points_balance = v_new_balance
  WHERE id = p_loyalty_account_id AND business_id = p_business_id;

  INSERT INTO public.reward_redemptions (
    business_id, branch_id, loyalty_account_id, reward_id,
    status, created_by, points_spent
  )
  VALUES (
    p_business_id, p_branch_id, p_loyalty_account_id, p_reward_id,
    'approved', auth.uid(), v_cost
  )
  RETURNING id INTO v_redemption_id;

  INSERT INTO public.point_transactions (
    business_id, branch_id, loyalty_account_id, points,
    transaction_type, description, created_by
  )
  VALUES (
    p_business_id, p_branch_id, p_loyalty_account_id, v_cost,
    'redeem', 'استبدال مكافأة: ' || v_reward_name, auth.uid()
  );

  RETURN jsonb_build_object(
    'success', true,
    'redemption_id', v_redemption_id,
    'new_balance', v_new_balance
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_redeem_reward_for_branch(uuid, uuid, uuid, uuid) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_redeem_reward_for_branch(uuid, uuid, uuid, uuid) TO authenticated;

-- Canonicalize Egyptian phone formats so 010... and +2010... resolve to one customer.
CREATE OR REPLACE FUNCTION public.wafy_normalize_phone(p_phone text)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = ''
AS $function$
  WITH normalized AS (
    SELECT
      pg_catalog.regexp_replace(COALESCE(p_phone, ''), '[^0-9+]', '', 'g') AS raw_phone,
      pg_catalog.regexp_replace(COALESCE(p_phone, ''), '[^0-9]', '', 'g') AS digits
  )
  SELECT CASE
    WHEN raw_phone = '' THEN NULL
    WHEN pg_catalog.left(digits, 2) = '00' THEN '+' || pg_catalog.substr(digits, 3)
    WHEN pg_catalog.left(raw_phone, 1) = '+' THEN '+' || digits
    WHEN pg_catalog.length(digits) = 10 AND pg_catalog.left(digits, 1) = '1' THEN '+20' || digits
    WHEN pg_catalog.length(digits) = 11 AND pg_catalog.left(digits, 1) = '0' THEN '+2' || pg_catalog.substr(digits, 2)
    WHEN pg_catalog.length(digits) IN (11, 12) AND pg_catalog.left(digits, 2) = '20' THEN '+' || digits
    ELSE digits
  END
  FROM normalized;
$function$;
REVOKE ALL ON FUNCTION public.wafy_normalize_phone(text) FROM PUBLIC, anon, authenticated;

-- 6) Safe customer creation for branch staff. Customers and balances remain business-wide.
CREATE OR REPLACE FUNCTION public.wafy_branch_create_customer(
  p_business_id uuid,
  p_branch_id uuid,
  p_full_name text,
  p_phone text,
  p_email text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_phone text;
  v_email text;
  v_phone_digits text;
  v_customer_id uuid;
  v_account_id uuid;
  v_balance integer;
  v_card_number text;
  v_qr_token uuid;
  v_match_count integer;
  v_archived_at timestamptz;
  v_existing boolean := false;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'يجب تسجيل الدخول أولاً';
  END IF;
  IF NOT public.wafy_has_branch_access(p_business_id, p_branch_id) THEN
    RAISE EXCEPTION 'ليست لديك صلاحية إضافة عميل لهذا الفرع';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.branches b
    WHERE b.id = p_branch_id AND b.business_id = p_business_id AND b.is_active = true
  ) THEN
    RAISE EXCEPTION 'الفرع غير موجود أو غير نشط';
  END IF;
  IF NULLIF(btrim(p_full_name), '') IS NULL THEN
    RAISE EXCEPTION 'اسم العميل مطلوب';
  END IF;

  v_phone := public.wafy_normalize_phone(p_phone);
  v_phone_digits := regexp_replace(COALESCE(p_phone, ''), '[^0-9]', '', 'g');
  IF v_phone IS NOT NULL AND (length(v_phone_digits) < 8 OR length(v_phone_digits) > 15) THEN
    RAISE EXCEPTION 'رقم الهاتف غير صحيح';
  END IF;
  v_email := NULLIF(lower(btrim(COALESCE(p_email, ''))), '');
  IF v_phone IS NULL AND v_email IS NULL THEN
    RAISE EXCEPTION 'يجب إدخال رقم هاتف أو بريد إلكتروني لمنع تكرار العميل';
  END IF;

  IF v_phone IS NOT NULL THEN
    PERFORM pg_advisory_xact_lock(
      hashtext(p_business_id::text),
      hashtext('phone:' || v_phone)
    );
  END IF;
  IF v_email IS NOT NULL THEN
    PERFORM pg_advisory_xact_lock(
      hashtext(p_business_id::text),
      hashtext('email:' || v_email)
    );
  END IF;

  SELECT count(DISTINCT c.id) INTO v_match_count
  FROM public.customers c
  WHERE c.business_id = p_business_id
    AND (
      (v_phone IS NOT NULL AND public.wafy_normalize_phone(c.phone) = v_phone)
      OR (v_email IS NOT NULL AND lower(COALESCE(c.email, '')) = v_email)
    );

  IF v_match_count > 1 THEN
    RAISE EXCEPTION 'رقم الهاتف والبريد يشيران إلى عميلين مختلفين؛ راجع بيانات العميل قبل المتابعة';
  END IF;

  SELECT c.id, c.archived_at
  INTO v_customer_id, v_archived_at
  FROM public.customers c
  WHERE c.business_id = p_business_id
    AND (
      (v_phone IS NOT NULL AND public.wafy_normalize_phone(c.phone) = v_phone)
      OR (v_email IS NOT NULL AND lower(COALESCE(c.email, '')) = v_email)
    )
  ORDER BY c.created_at
  LIMIT 1
  FOR UPDATE;

  IF v_customer_id IS NOT NULL AND v_archived_at IS NOT NULL THEN
    RAISE EXCEPTION 'هذا العميل مؤرشف؛ راجع إدارة النشاط قبل إعادة استخدام حسابه';
  END IF;

  IF v_customer_id IS NOT NULL THEN
    v_existing := true;
  ELSE
    INSERT INTO public.customers (business_id, full_name, phone, email)
    VALUES (p_business_id, btrim(p_full_name), v_phone, v_email)
    RETURNING id INTO v_customer_id;
  END IF;

  INSERT INTO public.loyalty_accounts (business_id, customer_id, points_balance, card_number)
  VALUES (
    p_business_id,
    v_customer_id,
    0,
    'WFY-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8))
  )
  ON CONFLICT (business_id, customer_id) DO NOTHING;

  SELECT la.id, la.points_balance, la.card_number, la.qr_token
  INTO v_account_id, v_balance, v_card_number, v_qr_token
  FROM public.loyalty_accounts la
  WHERE la.business_id = p_business_id AND la.customer_id = v_customer_id;

  RETURN jsonb_build_object(
    'success', true,
    'existing_customer', v_existing,
    'customer_id', v_customer_id,
    'loyalty_account_id', v_account_id,
    'points_balance', v_balance,
    'card_number', v_card_number,
    'qr_token', v_qr_token
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_branch_create_customer(uuid, uuid, text, text, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_branch_create_customer(uuid, uuid, text, text, text) TO authenticated;

-- 7) RLS: business owners/admins retain existing broad access. Branch-only users
-- can read shared customer/account/reward data, but only their own branch history.
-- Remove every pre-existing branches policy before installing the intended
-- least-privilege set. PostgreSQL combines permissive policies with OR, so
-- leaving an unknown legacy policy could silently broaden branch visibility.
DO $wafy_policy$
DECLARE
  v_policy record;
BEGIN
  FOR v_policy IN
    SELECT policyname
    FROM pg_catalog.pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'branches'
  LOOP
    EXECUTE pg_catalog.format('DROP POLICY %I ON public.branches', v_policy.policyname);
  END LOOP;
END;
$wafy_policy$;

CREATE POLICY branches_read
ON public.branches
FOR SELECT TO authenticated
USING (
  public.has_business_role(
    business_id,
    ARRAY['owner','admin']::text[]
  )
  OR public.wafy_is_assigned_branch(business_id, id)
);
-- Branch creation and updates are restricted to business owners/admins
-- (and platform admins through has_business_role). There is deliberately
-- no DELETE policy: branches are deactivated, never physically deleted here.
CREATE POLICY branches_insert
ON public.branches
FOR INSERT TO authenticated
WITH CHECK (
  public.has_business_role(
    business_id,
    ARRAY['owner','admin']::text[]
  )
);
CREATE POLICY branches_update
ON public.branches
FOR UPDATE TO authenticated
USING (
  public.has_business_role(
    business_id,
    ARRAY['owner','admin']::text[]
  )
)
WITH CHECK (
  public.has_business_role(
    business_id,
    ARRAY['owner','admin']::text[]
  )
);

-- A branch belongs permanently to the business that created it.
-- RLS alone is not sufficient if an administrator belongs to two businesses.
CREATE OR REPLACE FUNCTION public.wafy_prevent_branch_reassignment()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $function$
BEGIN
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.business_id IS DISTINCT FROM OLD.business_id THEN
    RAISE EXCEPTION 'لا يمكن نقل الفرع إلى نشاط آخر أو تغيير معرّفه';
  END IF;
  RETURN NEW;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_prevent_branch_reassignment() FROM PUBLIC, anon, authenticated;
DROP TRIGGER IF EXISTS wafy_branch_identity_immutable ON public.branches;
CREATE TRIGGER wafy_branch_identity_immutable
BEFORE UPDATE OF id, business_id ON public.branches
FOR EACH ROW
EXECUTE FUNCTION public.wafy_prevent_branch_reassignment();

DROP POLICY IF EXISTS customers_branch_read ON public.customers;
CREATE POLICY customers_branch_read
ON public.customers
FOR SELECT TO authenticated
USING (
  archived_at IS NULL
  AND public.wafy_is_branch_business_member(business_id)
);

DROP POLICY IF EXISTS loyalty_branch_read ON public.loyalty_accounts;
CREATE POLICY loyalty_branch_read
ON public.loyalty_accounts
FOR SELECT TO authenticated
USING (
  public.wafy_is_branch_business_member(business_id)
  AND EXISTS (
    SELECT 1 FROM public.customers c
    WHERE c.id = loyalty_accounts.customer_id
      AND c.business_id = loyalty_accounts.business_id
      AND c.archived_at IS NULL
  )
);

DROP POLICY IF EXISTS rewards_branch_read ON public.rewards;
CREATE POLICY rewards_branch_read
ON public.rewards
FOR SELECT TO authenticated
USING (
  is_active = true
  AND public.wafy_is_branch_business_member(business_id)
);

DROP POLICY IF EXISTS transactions_branch_read ON public.point_transactions;
CREATE POLICY transactions_branch_read
ON public.point_transactions
FOR SELECT TO authenticated
USING (
  branch_id IS NOT NULL
  AND public.wafy_is_assigned_branch_manager(business_id, branch_id)
);

DROP POLICY IF EXISTS redemptions_branch_read ON public.reward_redemptions;
CREATE POLICY redemptions_branch_read
ON public.reward_redemptions
FOR SELECT TO authenticated
USING (
  branch_id IS NOT NULL
  AND public.wafy_is_assigned_branch_manager(business_id, branch_id)
);


-- 10) Branch users may read the shared business point rules for purchase previews.
DROP POLICY IF EXISTS "branch members read point rules" ON public.business_point_rules;
CREATE POLICY "branch members read point rules"
  ON public.business_point_rules
  FOR SELECT TO authenticated
  USING (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin']::text[]
    )
    OR EXISTS (
      SELECT 1
      FROM public.branch_members bm
      JOIN public.branches b
        ON b.id = bm.branch_id
       AND b.business_id = bm.business_id
      WHERE bm.business_id = business_point_rules.business_id
        AND bm.user_id = (SELECT auth.uid())
        AND bm.is_active = true
        AND b.is_active = true
    )
  );

-- The legacy manual-points RPC is restricted to business owners/admins.
-- Branch-only staff must use the purchase-amount RPC below.
CREATE OR REPLACE FUNCTION public.wafy_adjust_points_for_branch(
  p_business_id uuid,
  p_branch_id uuid,
  p_loyalty_account_id uuid,
  p_points integer,
  p_description text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_balance integer;
  v_new_balance integer;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF NOT public.has_business_role(
    p_business_id,
    ARRAY['owner','admin']::text[]
  ) THEN
    RAISE EXCEPTION 'Manual point adjustments require business owner/admin permission';
  END IF;
  IF p_points IS NULL OR p_points <= 0 THEN
    RAISE EXCEPTION 'Points to add must be a positive integer';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.branches b
    WHERE b.id = p_branch_id
      AND b.business_id = p_business_id
      AND b.is_active = true
  ) THEN
    RAISE EXCEPTION 'Branch not found or inactive';
  END IF;

  SELECT la.points_balance INTO v_balance
  FROM public.loyalty_accounts la
  JOIN public.customers c
    ON c.id = la.customer_id AND c.business_id = la.business_id
  WHERE la.id = p_loyalty_account_id
    AND la.business_id = p_business_id
    AND c.archived_at IS NULL
  FOR UPDATE OF la;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Loyalty account not found';
  END IF;

  IF v_balance::bigint + p_points::bigint > 2147483647 THEN
    RAISE EXCEPTION 'Invalid resulting points balance';
  END IF;
  v_new_balance := v_balance + p_points;

  PERFORM set_config('wafy.branch_id', p_branch_id::text, true);
  PERFORM set_config(
    'wafy.transaction_description',
    pg_catalog.left(
      COALESCE(NULLIF(pg_catalog.btrim(p_description), ''), 'إضافة نقاط يدوية'),
      500
    ),
    true
  );

  UPDATE public.loyalty_accounts
  SET points_balance = v_new_balance
  WHERE id = p_loyalty_account_id
    AND business_id = p_business_id;

  RETURN jsonb_build_object('success', true, 'new_balance', v_new_balance);
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_adjust_points_for_branch(uuid, uuid, uuid, integer, text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_adjust_points_for_branch(uuid, uuid, uuid, integer, text) TO authenticated;

-- Purchase amount is authoritative: the server calculates earned points from
-- the business rules, so a branch-only user cannot submit an arbitrary points count.
CREATE OR REPLACE FUNCTION public.wafy_earn_purchase_points_for_branch(
  p_business_id uuid,
  p_branch_id uuid,
  p_loyalty_account_id uuid,
  p_purchase_amount numeric
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_balance integer;
  v_new_balance integer;
  v_remaining numeric(14,2);
  v_units numeric;
  v_points numeric := 0;
  v_rule record;
  v_description text;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_purchase_amount IS NULL
     OR p_purchase_amount <= 0
     OR p_purchase_amount > 9999999999.99
     OR p_purchase_amount <> pg_catalog.round(p_purchase_amount, 2) THEN
    RAISE EXCEPTION 'Enter a valid purchase amount greater than zero (up to 2 decimals)';
  END IF;
  IF NOT public.wafy_has_branch_access(p_business_id, p_branch_id) THEN
    RAISE EXCEPTION 'Not authorized for this branch';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.branches b
    WHERE b.id = p_branch_id
      AND b.business_id = p_business_id
      AND b.is_active = true
  ) THEN
    RAISE EXCEPTION 'Branch not found or inactive';
  END IF;

  v_remaining := p_purchase_amount;
  FOR v_rule IN
    SELECT r.amount, r.points
    FROM public.business_point_rules r
    WHERE r.business_id = p_business_id
    ORDER BY r.amount DESC
  LOOP
    v_units := pg_catalog.floor(v_remaining / v_rule.amount);
    IF v_units > 0 THEN
      v_points := v_points + (v_units * v_rule.points);
      IF v_points > 2147483647 THEN
        RAISE EXCEPTION 'Calculated points exceed the allowed balance limit';
      END IF;
      v_remaining := pg_catalog.round(v_remaining - (v_units * v_rule.amount), 2);
    END IF;
  END LOOP;

  IF v_points <= 0 THEN
    RAISE EXCEPTION 'Purchase amount does not meet any point rule';
  END IF;
  IF v_points > 2147483647 THEN
    RAISE EXCEPTION 'Calculated points exceed the allowed balance limit';
  END IF;

  SELECT la.points_balance INTO v_balance
  FROM public.loyalty_accounts la
  JOIN public.customers c
    ON c.id = la.customer_id
   AND c.business_id = la.business_id
  WHERE la.id = p_loyalty_account_id
    AND la.business_id = p_business_id
    AND c.archived_at IS NULL
  FOR UPDATE OF la;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Loyalty account not found';
  END IF;
  IF v_balance::bigint + v_points > 2147483647 THEN
    RAISE EXCEPTION 'Resulting points balance exceeds the allowed limit';
  END IF;
  v_new_balance := (v_balance::bigint + v_points)::integer;

  v_description :=
    'مشتريات بقيمة ' || p_purchase_amount::text ||
    ' جنيه — ' || v_points::text || ' نقطة';

  PERFORM set_config('wafy.branch_id', p_branch_id::text, true);
  PERFORM set_config('wafy.transaction_description', v_description, true);

  UPDATE public.loyalty_accounts
  SET points_balance = v_new_balance
  WHERE id = p_loyalty_account_id
    AND business_id = p_business_id;

  RETURN jsonb_build_object(
    'success', true,
    'purchase_amount', p_purchase_amount,
    'points_earned', v_points,
    'new_balance', v_new_balance,
    'unqualified_amount', v_remaining
  );
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_earn_purchase_points_for_branch(uuid, uuid, uuid, numeric) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.wafy_earn_purchase_points_for_branch(uuid, uuid, uuid, numeric) TO authenticated;

COMMIT;

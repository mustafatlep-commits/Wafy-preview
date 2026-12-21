-- Idempotency protection for branch-scoped point adjustments, purchases, and redemptions.
-- A request UUID is generated once by the client and reused until a confirmed success.
-- The old RPC signatures are made non-callable by browser roles; the wrappers below
-- serialize each request, return the first result on retry, and reject key reuse
-- Cached responses are tagged as replayed so clients can recover without misreporting a new transaction.
-- with a different payload.

BEGIN;

CREATE TABLE public.wafy_operation_idempotency (
  business_id uuid NOT NULL REFERENCES public.businesses(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  operation text NOT NULL CHECK (
    operation IN ('branch_manual_points', 'branch_purchase_points', 'branch_reward_redemption')
  ),
  request_id uuid NOT NULL,
  request_fingerprint text NOT NULL,
  response jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  PRIMARY KEY (business_id, user_id, operation, request_id)
);

ALTER TABLE public.wafy_operation_idempotency ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.wafy_operation_idempotency FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.wafy_operation_idempotency FROM service_role;

CREATE OR REPLACE FUNCTION public.wafy_adjust_points_for_branch(
  p_business_id uuid,
  p_branch_id uuid,
  p_loyalty_account_id uuid,
  p_points integer,
  p_description text,
  p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_user_id uuid;
  v_hash text;
  v_saved_hash text;
  v_response jsonb;
  v_balance integer;
  v_new_balance integer;
BEGIN
  v_user_id := auth.uid();
  IF v_user_id IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_request_id IS NULL THEN
    RAISE EXCEPTION 'Request ID is required';
  END IF;
  -- Re-check current authorization before returning a cached response.
  IF NOT public.wafy_has_branch_access(p_business_id, p_branch_id) THEN
    RAISE EXCEPTION 'Not authorized for this branch';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.branches b
    WHERE b.id = p_branch_id AND b.business_id = p_business_id AND b.is_active = true
  ) THEN
    RAISE EXCEPTION 'Branch not found or inactive';
  END IF;
  IF NOT EXISTS (
    SELECT 1
    FROM public.loyalty_accounts la
    JOIN public.customers c ON c.id = la.customer_id AND c.business_id = la.business_id
    WHERE la.id = p_loyalty_account_id
      AND la.business_id = p_business_id
      AND c.archived_at IS NULL
  ) THEN
    RAISE EXCEPTION 'Loyalty account not found';
  END IF;

  v_hash := pg_catalog.jsonb_build_object(
    'business_id', p_business_id,
    'branch_id', p_branch_id,
    'loyalty_account_id', p_loyalty_account_id,
    'points', p_points,
    'description', p_description
  )::text;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(p_business_id::text || ':' || v_user_id::text),
    pg_catalog.hashtext('branch_manual_points:' || p_request_id::text)
  );

  SELECT request_fingerprint, response INTO v_saved_hash, v_response
  FROM public.wafy_operation_idempotency
  WHERE business_id = p_business_id
    AND user_id = v_user_id
    AND operation = 'branch_manual_points'
    AND request_id = p_request_id;

  IF FOUND THEN
    IF v_saved_hash <> v_hash THEN
      RAISE EXCEPTION 'Request ID was already used with different operation data';
    END IF;
    RETURN v_response || pg_catalog.jsonb_build_object('replayed', true);
  END IF;

  IF p_points IS NULL OR p_points <= 0 THEN
    RAISE EXCEPTION 'Points to add must be a positive integer';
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

  PERFORM pg_catalog.set_config('wafy.branch_id', p_branch_id::text, true);
  PERFORM pg_catalog.set_config(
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

  v_response := pg_catalog.jsonb_build_object(
    'success', true,
    'new_balance', v_new_balance,
    'replayed', false
  );

  INSERT INTO public.wafy_operation_idempotency (
    business_id, user_id, operation, request_id, request_fingerprint, response
  ) VALUES (
    p_business_id, v_user_id, 'branch_manual_points', p_request_id, v_hash, v_response
  );

  RETURN v_response;
END;
$function$;

CREATE OR REPLACE FUNCTION public.wafy_earn_purchase_points_for_branch(
  p_business_id uuid,
  p_branch_id uuid,
  p_loyalty_account_id uuid,
  p_purchase_amount numeric,
  p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_user_id uuid;
  v_hash text;
  v_saved_hash text;
  v_response jsonb;
BEGIN
  v_user_id := auth.uid();
  IF v_user_id IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_request_id IS NULL THEN
    RAISE EXCEPTION 'Request ID is required';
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
  IF NOT EXISTS (
    SELECT 1
    FROM public.loyalty_accounts la
    JOIN public.customers c ON c.id = la.customer_id AND c.business_id = la.business_id
    WHERE la.id = p_loyalty_account_id
      AND la.business_id = p_business_id
      AND c.archived_at IS NULL
  ) THEN
    RAISE EXCEPTION 'Loyalty account not found';
  END IF;

  v_hash := pg_catalog.jsonb_build_object(
    'business_id', p_business_id,
    'branch_id', p_branch_id,
    'loyalty_account_id', p_loyalty_account_id,
    'purchase_amount', p_purchase_amount
  )::text;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(p_business_id::text || ':' || v_user_id::text),
    pg_catalog.hashtext('branch_purchase_points:' || p_request_id::text)
  );

  SELECT request_fingerprint, response INTO v_saved_hash, v_response
  FROM public.wafy_operation_idempotency
  WHERE business_id = p_business_id
    AND user_id = v_user_id
    AND operation = 'branch_purchase_points'
    AND request_id = p_request_id;

  IF FOUND THEN
    IF v_saved_hash <> v_hash THEN
      RAISE EXCEPTION 'Request ID was already used with different operation data';
    END IF;
    RETURN v_response || pg_catalog.jsonb_build_object('replayed', true);
  END IF;

  v_response := public.wafy_earn_purchase_points_for_branch(
    p_business_id, p_branch_id, p_loyalty_account_id, p_purchase_amount
  );

  v_response := v_response || pg_catalog.jsonb_build_object('replayed', false);

  INSERT INTO public.wafy_operation_idempotency (
    business_id, user_id, operation, request_id, request_fingerprint, response
  ) VALUES (
    p_business_id, v_user_id, 'branch_purchase_points', p_request_id, v_hash, v_response
  );

  RETURN v_response;
END;
$function$;

CREATE OR REPLACE FUNCTION public.wafy_redeem_reward_for_branch(
  p_business_id uuid,
  p_branch_id uuid,
  p_loyalty_account_id uuid,
  p_reward_id uuid,
  p_request_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_user_id uuid;
  v_hash text;
  v_saved_hash text;
  v_response jsonb;
BEGIN
  v_user_id := auth.uid();
  IF v_user_id IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;
  IF p_request_id IS NULL THEN
    RAISE EXCEPTION 'Request ID is required';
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
  IF NOT EXISTS (
    SELECT 1
    FROM public.loyalty_accounts la
    JOIN public.customers c ON c.id = la.customer_id AND c.business_id = la.business_id
    WHERE la.id = p_loyalty_account_id
      AND la.business_id = p_business_id
      AND c.archived_at IS NULL
  ) THEN
    RAISE EXCEPTION 'Loyalty account not found';
  END IF;

  v_hash := pg_catalog.jsonb_build_object(
    'business_id', p_business_id,
    'branch_id', p_branch_id,
    'loyalty_account_id', p_loyalty_account_id,
    'reward_id', p_reward_id
  )::text;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtext(p_business_id::text || ':' || v_user_id::text),
    pg_catalog.hashtext('branch_reward_redemption:' || p_request_id::text)
  );

  SELECT request_fingerprint, response INTO v_saved_hash, v_response
  FROM public.wafy_operation_idempotency
  WHERE business_id = p_business_id
    AND user_id = v_user_id
    AND operation = 'branch_reward_redemption'
    AND request_id = p_request_id;

  IF FOUND THEN
    IF v_saved_hash <> v_hash THEN
      RAISE EXCEPTION 'Request ID was already used with different operation data';
    END IF;
    RETURN v_response || pg_catalog.jsonb_build_object('replayed', true);
  END IF;

  v_response := public.wafy_redeem_reward_for_branch(
    p_business_id, p_branch_id, p_loyalty_account_id, p_reward_id
  );

  v_response := v_response || pg_catalog.jsonb_build_object('replayed', false);

  INSERT INTO public.wafy_operation_idempotency (
    business_id, user_id, operation, request_id, request_fingerprint, response
  ) VALUES (
    p_business_id, v_user_id, 'branch_reward_redemption', p_request_id, v_hash, v_response
  );

  RETURN v_response;
END;
$function$;

-- Disable the non-idempotent browser-callable signatures.
DO $revoke_legacy_manual_points$
BEGIN
  IF pg_catalog.to_regprocedure(
    'public.wafy_adjust_points_for_branch(uuid,uuid,uuid,integer,text)'
  ) IS NOT NULL THEN
    EXECUTE 'REVOKE ALL ON FUNCTION public.wafy_adjust_points_for_branch(uuid, uuid, uuid, integer, text) FROM PUBLIC, anon, authenticated';
  END IF;
END;
$revoke_legacy_manual_points$;
REVOKE ALL ON FUNCTION public.wafy_earn_purchase_points_for_branch(uuid, uuid, uuid, numeric) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.wafy_redeem_reward_for_branch(uuid, uuid, uuid, uuid) FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION public.wafy_adjust_points_for_branch(uuid, uuid, uuid, integer, text, uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.wafy_earn_purchase_points_for_branch(uuid, uuid, uuid, numeric, uuid) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.wafy_redeem_reward_for_branch(uuid, uuid, uuid, uuid, uuid) FROM PUBLIC, anon;

GRANT EXECUTE ON FUNCTION public.wafy_adjust_points_for_branch(uuid, uuid, uuid, integer, text, uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_earn_purchase_points_for_branch(uuid, uuid, uuid, numeric, uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_redeem_reward_for_branch(uuid, uuid, uuid, uuid, uuid) TO authenticated;

COMMIT;

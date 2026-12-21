-- WAFY: close legacy direct-write paths for shared loyalty balances and ledgers.
-- This migration preserves customer sync and zero-balance account creation.
-- All balance changes and ledger writes must go through the reviewed SECURITY DEFINER RPCs.
BEGIN;

-- Remove every existing policy on these three tables first. PostgreSQL combines
-- permissive policies with OR, so leaving an older ALL/INSERT policy in place
-- would silently keep the direct-write path open.
DO $wafy_drop_ledger_policies$
DECLARE
  v_policy record;
BEGIN
  FOR v_policy IN
    SELECT schemaname, tablename, policyname
    FROM pg_catalog.pg_policies
    WHERE schemaname = 'public'
      AND tablename IN ('loyalty_accounts', 'point_transactions', 'reward_redemptions')
  LOOP
    EXECUTE pg_catalog.format(
      'DROP POLICY %I ON %I.%I',
      v_policy.policyname,
      v_policy.schemaname,
      v_policy.tablename
    );
  END LOOP;
END;
$wafy_drop_ledger_policies$;

ALTER TABLE public.loyalty_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.point_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reward_redemptions ENABLE ROW LEVEL SECURITY;

-- Rebuild read access explicitly. Owners/admins (including platform admins)
-- retain business-wide visibility. Branch members can read shared balances;
-- only branch managers can read branch transaction/redemption history.
CREATE POLICY loyalty_accounts_scoped_read
ON public.loyalty_accounts
FOR SELECT TO authenticated
USING (
  public.has_business_role(business_id, ARRAY['owner', 'admin']::text[])
  OR (
    public.wafy_is_branch_business_member(business_id)
    AND EXISTS (
      SELECT 1
      FROM public.customers c
      WHERE c.id = loyalty_accounts.customer_id
        AND c.business_id = loyalty_accounts.business_id
        AND c.archived_at IS NULL
    )
  )
);

-- The existing client sync may create a missing loyalty account, but it may
-- only create it with a zero balance for a customer in the same business.
-- Branch-only users create customers/accounts through the guarded RPC instead.
CREATE POLICY loyalty_accounts_zero_balance_create
ON public.loyalty_accounts
FOR INSERT TO authenticated
WITH CHECK (
  public.has_business_role(business_id, ARRAY['owner', 'admin']::text[])
  AND points_balance = 0
  AND EXISTS (
    SELECT 1
    FROM public.customers c
    WHERE c.id = customer_id
      AND c.business_id = loyalty_accounts.business_id
  )
);

CREATE POLICY point_transactions_scoped_read
ON public.point_transactions
FOR SELECT TO authenticated
USING (
  public.has_business_role(business_id, ARRAY['owner', 'admin']::text[])
  OR public.wafy_is_assigned_branch_manager(business_id, branch_id)
);

CREATE POLICY reward_redemptions_scoped_read
ON public.reward_redemptions
FOR SELECT TO authenticated
USING (
  public.has_business_role(business_id, ARRAY['owner', 'admin']::text[])
  OR public.wafy_is_assigned_branch_manager(business_id, branch_id)
);

-- Browser clients may read the ledger and create zero-balance accounts, but
-- cannot directly change balances or insert/edit/delete ledger records.
-- SECURITY DEFINER RPCs continue to perform the atomic writes as their owner.
REVOKE ALL PRIVILEGES ON TABLE public.loyalty_accounts
  FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT ON TABLE public.loyalty_accounts TO authenticated;

REVOKE ALL PRIVILEGES ON TABLE public.point_transactions
  FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.point_transactions TO authenticated;

REVOKE ALL PRIVILEGES ON TABLE public.reward_redemptions
  FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.reward_redemptions TO authenticated;

-- Retire the pre-branch RPC entry points for browser sessions. They accept no
-- branch_id and are no longer used by the current WAFY UI. Keep the functions
-- themselves for controlled server-side/backward-compatibility review.
DO $wafy_revoke_legacy_ledger_rpcs$
DECLARE
  v_function record;
BEGIN
  FOR v_function IN
    SELECT
      p.proname,
      pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_arguments
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.prokind = 'f'
      AND p.proname IN ('wafy_adjust_points', 'wafy_redeem_reward')
  LOOP
    EXECUTE pg_catalog.format(
      'REVOKE EXECUTE ON FUNCTION public.%I(%s) FROM PUBLIC, anon, authenticated',
      v_function.proname,
      v_function.identity_arguments
    );
  END LOOP;
END;
$wafy_revoke_legacy_ledger_rpcs$;

COMMENT ON TABLE public.loyalty_accounts IS
  'WAFY shared loyalty balances. Authenticated clients may create zero-balance accounts; balance changes must use authorized SECURITY DEFINER RPCs.';
COMMENT ON TABLE public.point_transactions IS
  'WAFY immutable points ledger. Writes are performed only by authorized SECURITY DEFINER RPCs.';
COMMENT ON TABLE public.reward_redemptions IS
  'WAFY redemption ledger. Writes are performed only by authorized SECURITY DEFINER RPCs.';

COMMIT;

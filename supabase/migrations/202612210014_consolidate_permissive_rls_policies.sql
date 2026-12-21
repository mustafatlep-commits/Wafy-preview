-- Consolidate overlapping permissive policies without broadening access.
-- Write permissions retain their original role predicates; read paths are OR-combined.
BEGIN;

-- business_members: the platform-admin policy is redundant because
-- has_business_role() already returns true for the platform Super Admin.
DROP POLICY IF EXISTS platform_admin_manage_business_members ON public.business_members;
DROP POLICY IF EXISTS members_manage ON public.business_members;

CREATE POLICY members_insert
  ON public.business_members FOR INSERT TO authenticated
  WITH CHECK (public.has_business_role(business_id, ARRAY['owner','admin']::text[]));

CREATE POLICY members_update
  ON public.business_members FOR UPDATE TO authenticated
  USING (public.has_business_role(business_id, ARRAY['owner','admin']::text[]))
  WITH CHECK (public.has_business_role(business_id, ARRAY['owner','admin']::text[]));

CREATE POLICY members_delete
  ON public.business_members FOR DELETE TO authenticated
  USING (public.has_business_role(business_id, ARRAY['owner','admin']::text[]));

-- business_point_rules: combine business-admin and active branch-member reads.
DROP POLICY IF EXISTS "branch members read point rules" ON public.business_point_rules;
DROP POLICY IF EXISTS "business members read point rules" ON public.business_point_rules;

CREATE POLICY "business members read point rules"
  ON public.business_point_rules FOR SELECT TO authenticated
  USING (
    public.has_business_role(business_id, ARRAY['owner','admin']::text[])
    OR public.wafy_is_branch_business_member(business_id)
  );

-- businesses: keep the existing member SELECT policy; scope platform-admin
-- management to writes so it does not overlap the SELECT policy.
DROP POLICY IF EXISTS businesses_manage ON public.businesses;

CREATE POLICY businesses_insert
  ON public.businesses FOR INSERT TO authenticated
  WITH CHECK (public.is_platform_admin());

CREATE POLICY businesses_update
  ON public.businesses FOR UPDATE TO authenticated
  USING (public.is_platform_admin())
  WITH CHECK (public.is_platform_admin());

CREATE POLICY businesses_delete
  ON public.businesses FOR DELETE TO authenticated
  USING (public.is_platform_admin());

-- customers: business members retain full CRUD (including archived rows);
-- branch-only members receive SELECT on non-archived customers only.
DROP POLICY IF EXISTS customers_access ON public.customers;
DROP POLICY IF EXISTS customers_branch_read ON public.customers;

CREATE POLICY customers_business_read
  ON public.customers FOR SELECT TO authenticated
  USING (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager','staff']::text[]
    )
    OR (
      archived_at IS NULL
      AND public.wafy_is_branch_business_member(business_id)
    )
  );

CREATE POLICY customers_business_insert
  ON public.customers FOR INSERT TO authenticated
  WITH CHECK (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager','staff']::text[]
    )
  );

CREATE POLICY customers_business_update
  ON public.customers FOR UPDATE TO authenticated
  USING (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager','staff']::text[]
    )
  )
  WITH CHECK (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager','staff']::text[]
    )
  );

CREATE POLICY customers_business_delete
  ON public.customers FOR DELETE TO authenticated
  USING (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager','staff']::text[]
    )
  );

-- plans: all authenticated users retain read access; platform admins alone write.
DROP POLICY IF EXISTS plans_manage ON public.plans;

CREATE POLICY plans_insert
  ON public.plans FOR INSERT TO authenticated
  WITH CHECK (public.is_platform_admin());

CREATE POLICY plans_update
  ON public.plans FOR UPDATE TO authenticated
  USING (public.is_platform_admin())
  WITH CHECK (public.is_platform_admin());

CREATE POLICY plans_delete
  ON public.plans FOR DELETE TO authenticated
  USING (public.is_platform_admin());

-- rewards: combine business-member and branch-member reads. Branch-only members
-- still see active rewards only and receive no write permissions.
DROP POLICY IF EXISTS rewards_manage ON public.rewards;
DROP POLICY IF EXISTS rewards_branch_read ON public.rewards;

DROP POLICY IF EXISTS rewards_read ON public.rewards;
CREATE POLICY rewards_read
  ON public.rewards FOR SELECT TO authenticated
  USING (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager','staff']::text[]
    )
    OR (
      is_active = true
      AND public.wafy_is_branch_business_member(business_id)
    )
  );

CREATE POLICY rewards_insert
  ON public.rewards FOR INSERT TO authenticated
  WITH CHECK (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager']::text[]
    )
  );

CREATE POLICY rewards_update
  ON public.rewards FOR UPDATE TO authenticated
  USING (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager']::text[]
    )
  )
  WITH CHECK (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager']::text[]
    )
  );

CREATE POLICY rewards_delete
  ON public.rewards FOR DELETE TO authenticated
  USING (
    public.has_business_role(
      business_id,
      ARRAY['owner','admin','manager']::text[]
    )
  );

-- subscriptions: retain member SELECT; platform admin management is write-only.
DROP POLICY IF EXISTS subscriptions_manage ON public.subscriptions;

CREATE POLICY subscriptions_insert
  ON public.subscriptions FOR INSERT TO authenticated
  WITH CHECK (public.is_platform_admin());

CREATE POLICY subscriptions_update
  ON public.subscriptions FOR UPDATE TO authenticated
  USING (public.is_platform_admin())
  WITH CHECK (public.is_platform_admin());

CREATE POLICY subscriptions_delete
  ON public.subscriptions FOR DELETE TO authenticated
  USING (public.is_platform_admin());

COMMIT;

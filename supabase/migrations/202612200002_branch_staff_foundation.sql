-- WAFY: branch membership foundation
-- Adds branch-scoped staff/manager assignments without changing existing business memberships.
BEGIN;

ALTER TABLE public.branches
  ADD CONSTRAINT branches_id_business_id_unique UNIQUE (id, business_id);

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

ALTER TABLE public.branch_members ENABLE ROW LEVEL SECURITY;

REVOKE ALL PRIVILEGES ON TABLE public.branch_members FROM PUBLIC, anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.branch_members TO authenticated;

CREATE OR REPLACE FUNCTION public.wafy_can_manage_branch_members(p_branch_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT
    COALESCE(public.is_platform_admin(), false)
    OR EXISTS (
      SELECT 1
      FROM public.branches b
      JOIN public.business_members bm
        ON bm.business_id = b.business_id
      WHERE b.id = p_branch_id
        AND bm.user_id = auth.uid()
        AND bm.is_active = true
        AND bm.role IN ('owner', 'admin')
    )
    OR EXISTS (
      SELECT 1
      FROM public.branch_members own
      WHERE own.branch_id = p_branch_id
        AND own.user_id = auth.uid()
        AND own.is_active = true
        AND own.role = 'manager'
    );
$$;

REVOKE ALL ON FUNCTION public.wafy_can_manage_branch_members(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.wafy_can_manage_branch_members(uuid) TO authenticated;

CREATE POLICY branch_members_read
ON public.branch_members
FOR SELECT
TO authenticated
USING (
  user_id = auth.uid()
  OR public.wafy_can_manage_branch_members(branch_id)
);

CREATE POLICY branch_members_manage
ON public.branch_members
FOR ALL
TO authenticated
USING (public.wafy_can_manage_branch_members(branch_id))
WITH CHECK (
  public.wafy_can_manage_branch_members(branch_id)
  AND EXISTS (
    SELECT 1
    FROM public.branches b
    WHERE b.id = branch_id
      AND b.business_id = branch_members.business_id
  )
);

-- Branches: all active business roles can read; staff cannot mutate branches.
DROP POLICY IF EXISTS branches_access ON public.branches;

CREATE POLICY branches_read
ON public.branches
FOR SELECT
TO authenticated
USING (
  public.has_business_role(
    business_id,
    ARRAY['owner','admin','manager','staff']::text[]
  )
);

CREATE POLICY branches_manage
ON public.branches
FOR ALL
TO authenticated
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

COMMIT;

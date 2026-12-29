-- Add covering indexes for foreign-key columns reported by Supabase Performance Advisor.
-- Existing indexes are intentionally retained; no index is dropped.
CREATE INDEX IF NOT EXISTS audit_logs_business_id_fk_idx ON public.audit_logs (business_id);
CREATE INDEX IF NOT EXISTS audit_logs_user_id_fk_idx ON public.audit_logs (user_id);
CREATE INDEX IF NOT EXISTS branch_members_branch_business_fk_idx ON public.branch_members (branch_id, business_id);
CREATE INDEX IF NOT EXISTS business_members_user_id_fk_idx ON public.business_members (user_id);
CREATE INDEX IF NOT EXISTS loyalty_accounts_customer_business_fk_idx ON public.loyalty_accounts (customer_id, business_id);
CREATE INDEX IF NOT EXISTS payment_requests_reviewed_by_fk_idx ON public.payment_requests (reviewed_by);
CREATE INDEX IF NOT EXISTS platform_admin_permissions_granted_by_fk_idx ON public.platform_admin_permissions (granted_by);
CREATE INDEX IF NOT EXISTS point_transactions_branch_business_fk_idx ON public.point_transactions (branch_id, business_id);
CREATE INDEX IF NOT EXISTS point_transactions_created_by_fk_idx ON public.point_transactions (created_by);
CREATE INDEX IF NOT EXISTS point_transactions_account_business_fk_idx ON public.point_transactions (loyalty_account_id, business_id);
CREATE INDEX IF NOT EXISTS reward_redemptions_branch_business_fk_idx ON public.reward_redemptions (branch_id, business_id);
CREATE INDEX IF NOT EXISTS reward_redemptions_created_by_fk_idx ON public.reward_redemptions (created_by);
CREATE INDEX IF NOT EXISTS reward_redemptions_account_business_fk_idx ON public.reward_redemptions (loyalty_account_id, business_id);
CREATE INDEX IF NOT EXISTS reward_redemptions_reward_id_fk_idx ON public.reward_redemptions (reward_id);
CREATE INDEX IF NOT EXISTS rewards_business_id_fk_idx ON public.rewards (business_id);
CREATE INDEX IF NOT EXISTS subscriptions_business_id_fk_idx ON public.subscriptions (business_id);
CREATE INDEX IF NOT EXISTS subscriptions_plan_id_fk_idx ON public.subscriptions (plan_id);
CREATE INDEX IF NOT EXISTS wafy_pending_inv_branch_business_fk_idx ON public.wafy_pending_invitations (branch_id, business_id);
CREATE INDEX IF NOT EXISTS wafy_pending_inv_accepted_by_fk_idx ON public.wafy_pending_invitations (accepted_by);
CREATE INDEX IF NOT EXISTS wafy_pending_inv_business_id_fk_idx ON public.wafy_pending_invitations (business_id);
CREATE INDEX IF NOT EXISTS wafy_pending_inv_created_business_fk_idx ON public.wafy_pending_invitations (created_business_id);
CREATE INDEX IF NOT EXISTS wafy_pending_inv_invited_by_fk_idx ON public.wafy_pending_invitations (invited_by);

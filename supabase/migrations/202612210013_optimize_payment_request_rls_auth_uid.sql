-- Evaluate auth.uid() once per statement in payment-request RLS policies.
-- This preserves the existing membership and ownership predicates.
BEGIN;

DROP POLICY IF EXISTS "Business members read own payment requests"
  ON public.payment_requests;

CREATE POLICY "Business members read own payment requests"
  ON public.payment_requests
  FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1
      FROM public.business_members AS bm
      WHERE bm.business_id = payment_requests.business_id
        AND bm.user_id = (SELECT auth.uid())
        AND bm.is_active = true
    )
    OR EXISTS (
      SELECT 1
      FROM public.platform_admins AS pa
      WHERE pa.user_id = (SELECT auth.uid())
    )
  );

DROP POLICY IF EXISTS "Business owners submit payment requests"
  ON public.payment_requests;

CREATE POLICY "Business owners submit payment requests"
  ON public.payment_requests
  FOR INSERT
  TO authenticated
  WITH CHECK (
    amount = 299
    AND wallet_number = '01118285658'
    AND status = 'pending'
    AND EXISTS (
      SELECT 1
      FROM public.business_members AS bm
      WHERE bm.business_id = payment_requests.business_id
        AND bm.user_id = (SELECT auth.uid())
        AND bm.role = 'owner'
        AND bm.is_active = true
    )
  );

COMMIT;

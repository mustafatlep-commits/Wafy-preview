-- Allow the platform administrator to manage point rules for any business.
BEGIN;
-- Branch members remain read-only; they use branch-scoped purchase/earn RPCs.

CREATE OR REPLACE FUNCTION public.wafy_save_point_rules(
  p_business_id uuid,
  p_rules jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_count integer;
  v_distinct integer;
  v_result jsonb;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'يجب تسجيل الدخول أولاً';
  END IF;

  -- has_business_role includes the platform-admin check, while ordinary
  -- business users still need an active owner/admin membership.
  IF NOT public.has_business_role(
    p_business_id,
    ARRAY['owner', 'admin']::text[]
  ) THEN
    RAISE EXCEPTION 'ليست لديك صلاحية تعديل قواعد نقاط هذا النشاط';
  END IF;

  IF jsonb_typeof(p_rules) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'يجب إرسال قواعد النقاط في صورة قائمة';
  END IF;
  IF jsonb_array_length(p_rules) = 0 THEN
    RAISE EXCEPTION 'يجب إضافة قاعدة نقاط واحدة على الأقل';
  END IF;

  SELECT count(*), count(DISTINCT (x.amount))
    INTO v_count, v_distinct
  FROM jsonb_to_recordset(p_rules) AS x(amount numeric, points integer, sort_order integer);

  IF v_count <> jsonb_array_length(p_rules) OR v_count <> v_distinct
     OR EXISTS (
       SELECT 1 FROM jsonb_to_recordset(p_rules) AS x(amount numeric, points integer, sort_order integer)
       WHERE x.amount IS NULL OR x.amount <= 0 OR x.points IS NULL OR x.points < 0
     ) THEN
    RAISE EXCEPTION 'قواعد النقاط تحتوي على مبالغ أو نقاط غير صالحة أو مبالغ مكررة';
  END IF;

  DELETE FROM public.business_point_rules WHERE business_id = p_business_id;

  INSERT INTO public.business_point_rules (business_id, amount, points, sort_order)
  SELECT p_business_id, x.amount, x.points, COALESCE(x.sort_order, 0)
  FROM jsonb_to_recordset(p_rules) AS x(amount numeric, points integer, sort_order integer)
  ORDER BY COALESCE(x.sort_order, 0), x.amount;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id', r.id, 'amount', r.amount, 'points', r.points, 'sort_order', r.sort_order
  ) ORDER BY r.sort_order, r.amount), '[]'::jsonb)
  INTO v_result
  FROM public.business_point_rules r
  WHERE r.business_id = p_business_id;

  RETURN v_result;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_save_point_rules(uuid, jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_save_point_rules(uuid, jsonb) TO authenticated;

COMMIT;

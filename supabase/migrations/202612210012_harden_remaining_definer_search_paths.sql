-- Keep SECURITY DEFINER functions independent of caller-controlled schemas.
-- All referenced relations and auth helpers in these functions are schema-qualified.
BEGIN;

ALTER FUNCTION public.wafy_log_platform_action(text, jsonb, uuid)
  SET search_path = '';

ALTER FUNCTION public.wafy_my_business()
  SET search_path = '';

ALTER FUNCTION public.wafy_my_cards()
  SET search_path = '';

ALTER FUNCTION public.wafy_review_payment_request(uuid, text, text)
  SET search_path = '';

COMMIT;

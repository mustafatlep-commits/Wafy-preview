-- WAFY invitation throttling. Apply after review, before deploying the updated Edge Functions.
BEGIN;

CREATE TABLE IF NOT EXISTS public.wafy_invitation_rate_limits (
  bucket_key text PRIMARY KEY,
  window_started_at timestamptz NOT NULL,
  attempt_count integer NOT NULL CHECK (attempt_count > 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.wafy_invitation_rate_limits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.wafy_invitation_rate_limits FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.wafy_invitation_rate_limits TO service_role;

CREATE OR REPLACE FUNCTION public.wafy_consume_invitation_rate_limit(
  p_scope text,
  p_subject text,
  p_limit integer,
  p_window_seconds integer DEFAULT 3600
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_key text;
  v_started_at timestamptz;
  v_attempt_count integer;
BEGIN
  IF COALESCE(auth.role(), '') <> 'service_role' THEN
    RAISE EXCEPTION 'Service role required';
  END IF;
  IF NULLIF(btrim(p_scope), '') IS NULL
     OR NULLIF(btrim(p_subject), '') IS NULL
     OR p_limit < 1 OR p_limit > 100
     OR p_window_seconds < 60 OR p_window_seconds > 86400 THEN
    RAISE EXCEPTION 'Invalid invitation rate-limit parameters';
  END IF;

  -- Store only a one-way bucket key, not the submitted email or user identifier.
  v_key := pg_catalog.md5(p_scope || ':' || pg_catalog.lower(p_subject));

  INSERT INTO public.wafy_invitation_rate_limits
    (bucket_key, window_started_at, attempt_count, updated_at)
  VALUES (v_key, pg_catalog.now(), 1, pg_catalog.now())
  ON CONFLICT (bucket_key) DO UPDATE
  SET
    window_started_at = CASE
      WHEN wafy_invitation_rate_limits.window_started_at
           + pg_catalog.make_interval(secs => p_window_seconds) <= pg_catalog.now()
      THEN pg_catalog.now()
      ELSE wafy_invitation_rate_limits.window_started_at
    END,
    attempt_count = CASE
      WHEN wafy_invitation_rate_limits.window_started_at
           + pg_catalog.make_interval(secs => p_window_seconds) <= pg_catalog.now()
      THEN 1
      ELSE wafy_invitation_rate_limits.attempt_count + 1
    END,
    updated_at = pg_catalog.now()
  RETURNING window_started_at, attempt_count
  INTO v_started_at, v_attempt_count;

  -- Bound storage growth; expired buckets are no longer useful for throttling.
  DELETE FROM public.wafy_invitation_rate_limits
  WHERE updated_at < pg_catalog.now() - interval '7 days';

  RETURN v_attempt_count <= p_limit;
END;
$function$;

REVOKE ALL ON FUNCTION public.wafy_consume_invitation_rate_limit(text, text, integer, integer)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.wafy_consume_invitation_rate_limit(text, text, integer, integer)
  TO service_role;

COMMIT;

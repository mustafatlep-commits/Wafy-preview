-- Browser roles never need structural table privileges such as TRUNCATE,
-- REFERENCES, TRIGGER, or MAINTAIN. RLS does not protect TRUNCATE.
BEGIN;

REVOKE TRUNCATE, REFERENCES, TRIGGER, MAINTAIN
  ON ALL TABLES IN SCHEMA public
  FROM PUBLIC, anon, authenticated;

-- Customer removal in WAFY is soft-archive/restore via wafy_archive_customer.
-- Prevent direct hard deletion through the Data API.
REVOKE DELETE ON TABLE public.customers
  FROM PUBLIC, anon, authenticated;

DROP POLICY IF EXISTS customers_business_delete ON public.customers;

COMMIT;

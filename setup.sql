-- ═══════════════════════════════════════════════════════════════
-- Khursilo Security Setup — ORIGINAL day-1 version, HISTORICAL ONLY
-- DO NOT re-run this file as-is: several policies below were later
-- found too permissive and have since been locked down by dated
-- migrations (kh_admin_lockdown_migration.sql,
-- organiser_scoped_access_migration.sql, kh_halls_organiser_scoping.sql,
-- kh_bookings_insert_lockdown.sql, kh_bookings_payment_lockdown.sql,
-- kh_attendance_lockdown.sql, kh_booking_integrity_migration.sql).
-- Those files are the current source of truth for RLS on these tables.
-- Kept here only for: the kh_admin_tokens table shape and
-- verify_booking_amount(), which are still accurate.
-- ═══════════════════════════════════════════════════════════════


-- ── 1. Admin session tokens table ──────────────────────────────
-- Table shape only — intentionally NO permissive policies below.
-- Live access is service_role-only via the kh-admin-auth Edge Function
-- (login/verify/logout). The original anon-readable/writable policies
-- here let anyone forge a valid admin session without the PIN; they were
-- dropped live by kh_admin_lockdown_migration.sql and must stay dropped.
CREATE TABLE IF NOT EXISTS kh_admin_tokens (
  id         uuid DEFAULT gen_random_uuid() PRIMARY KEY,
  token      text NOT NULL UNIQUE,
  created_at timestamptz DEFAULT now(),
  expires_at timestamptz NOT NULL
);

ALTER TABLE kh_admin_tokens ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON kh_admin_tokens FROM anon;

CREATE INDEX IF NOT EXISTS idx_admin_tokens_expires ON kh_admin_tokens (expires_at);


-- ── 2. Payment amount verification function ─────────────────────
CREATE OR REPLACE FUNCTION verify_booking_amount(p_event_id uuid, p_seat_keys text[])
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  price_map  jsonb;
  total      integer := 0;
  key        text;
  raw_price  text;
BEGIN
  SELECT seat_price_map INTO price_map
  FROM kh_events
  WHERE id = p_event_id;

  IF price_map IS NULL THEN
    RETURN 0;
  END IF;

  FOREACH key IN ARRAY p_seat_keys LOOP
    raw_price := price_map ->> key;
    IF raw_price IS NOT NULL AND raw_price <> 'X' AND raw_price ~ '^\d+$' THEN
      total := total + raw_price::integer;
    END IF;
  END LOOP;

  RETURN total;
END;
$$;

GRANT EXECUTE ON FUNCTION verify_booking_amount(uuid, text[]) TO anon;


-- ── 3. Row Level Security — SUPERSEDED, see header ───────────────
-- The original anon INSERT/UPDATE "USING (true)" policies that used to
-- live here for kh_halls, kh_events, kh_bookings and kh_organisers have
-- been removed from this file. Re-running them would reopen holes already
-- closed by kh_admin_lockdown_migration.sql, organiser_scoped_access_migration.sql,
-- kh_halls_organiser_scoping.sql, kh_bookings_insert_lockdown.sql and
-- kh_bookings_payment_lockdown.sql. For a fresh environment, run the
-- dated migration files in order instead of this section.

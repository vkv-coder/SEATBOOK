-- Corrects kh_open_pass_sold_grant_fix.sql, which reopened anon/authenticated
-- direct INSERT/UPDATE on kh_open_pass_sold (plus a using(true)/with check(true)
-- policy) to work around a live "permission denied for table kh_open_pass_sold"
-- error hit while testing a pass-type booking on the ALICA event.
--
-- Root cause (confirmed live 2026-12-29): kh_open_pass_sold_lockdown.sql's own
-- fix never fully landed. It altered TWO trigger functions to SECURITY DEFINER
-- (kh_bookings_guard_pass_capacity, kh_bookings_release_pass_capacity) so
-- neither would need the invoking (anon/authenticated) role to hold a grant on
-- this table. Live inspection shows only kh_bookings_release_pass_capacity is
-- actually SECURITY DEFINER (prosecdef=true) - kh_bookings_guard_pass_capacity
-- is still SECURITY INVOKER (prosecdef=false). That's the real source of the
-- permission-denied error: the guard function (the one that runs on every
-- booking) was still executing as the caller's own role the whole time.
-- kh_open_pass_sold_grant_fix.sql patched the symptom (reopen the table) instead
-- of finishing the actual fix (make the guard function SECURITY DEFINER too).
--
-- This migration finishes the real fix and re-closes the table.

alter function kh_bookings_guard_pass_capacity() security definer set search_path = public;

drop policy if exists "pass_sold_write_via_trigger" on kh_open_pass_sold;
revoke insert, update, delete on kh_open_pass_sold from anon, authenticated;

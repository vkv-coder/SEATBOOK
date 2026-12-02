-- "Unlisted" events: organiser can keep an event off khursilo.in's public
-- homepage listing permanently (independent of admin's status workflow),
-- while the direct booking link keeps working exactly as before. Unlike
-- access_code, this is not a secret - it's just a display flag, so it's
-- fine to expose via SELECT the same way other public event fields are.

alter table kh_events add column if not exists is_unlisted boolean not null default false;

grant select (is_unlisted) on kh_events to anon, authenticated;

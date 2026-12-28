-- **Erase accounts deactivated longer than the system's retention period** (GDPR Art. 5(1)(e)).
-- The period is the system's `deactivated-retention` value on the auth module; an operator runs
-- this by hand, or on a schedule, with that value. One transaction, committed only with
-- `commit=yes`.
--
--     psql -U curity -d curity -v ON_ERROR_STOP=1 -v retention='<365 days|never>' \
--       -v by='<operator>' -v commit=<yes|no> -f erase-expired.sql
--
-- **When an account was deactivated is this script's own record**: Curity keeps none, so each
-- run notes the accounts it finds inactive in `bluetext_erasure.inactive_since`, forgets the
-- ones that are active again, and erases those whose noted date is older than the period. The
-- clock therefore starts at the first run that sees an account inactive. Run it regularly;
-- an account is erased no earlier than the period after it was deactivated.

\set ON_ERROR_STOP on
\if :{?retention} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: retention is not given (an interval, or never)'; END $r$;
\endif
\if :{?by} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: by (who runs this) is not given'; END $r$;
\endif
\if :{?commit} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit is not given (yes|no)'; END $r$;
\endif
SELECT :'commit' IN ('yes', 'no') AS decided, :'retention' = 'never' AS never \gset
\if :decided \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit must be yes or no'; END $r$;
\endif
\if :never
  \echo 'retention is never: nothing to do'
  \quit
\endif

BEGIN;
\ir erase-function.sql
CREATE TABLE IF NOT EXISTS bluetext_erasure.inactive_since (
  account_id VARCHAR(64) PRIMARY KEY,
  since      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A malformed interval fails here, before anything is erased.
SELECT now() - :'retention'::interval AS cutoff \gset

DELETE FROM bluetext_erasure.inactive_since s
 USING accounts a WHERE a.account_id = s.account_id AND a.active <> 0;
INSERT INTO bluetext_erasure.inactive_since (account_id)
SELECT account_id FROM accounts a
 WHERE a.active = 0
   AND NOT EXISTS (SELECT 1 FROM bluetext_erasure.log l WHERE l.account_id = a.account_id)
ON CONFLICT DO NOTHING;

\echo '== erasing, past the retention period'
SELECT s.account_id, s.since FROM bluetext_erasure.inactive_since s
 WHERE s.since < :'cutoff'::timestamptz
   AND NOT EXISTS (SELECT 1 FROM bluetext_erasure.log l WHERE l.account_id = s.account_id);
SELECT pg_temp.erase_account(s.account_id, 'retention', :'by', 'retention ' || :'retention')
  FROM bluetext_erasure.inactive_since s
 WHERE s.since < :'cutoff'::timestamptz
   AND NOT EXISTS (SELECT 1 FROM bluetext_erasure.log l WHERE l.account_id = s.account_id);
DELETE FROM bluetext_erasure.inactive_since s
 USING bluetext_erasure.log l WHERE l.account_id = s.account_id;

SELECT :'commit' = 'yes' AS committing \gset
\if :committing
  COMMIT;
  \echo 'COMMITTED'
\else
  ROLLBACK;
  \echo 'rolled back (commit=no): nothing changed'
\endif

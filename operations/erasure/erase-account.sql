-- **Erase one account on request** (GDPR Art. 17). Run by an operator with the store's admin
-- credential. One transaction, committed only with `commit=yes`.
--
--     psql -U curity -d curity -v ON_ERROR_STOP=1 -v account_id=<id> -v by='<operator>' \
--       -v reference='<request or ticket>' -v deactivate=<yes|no> -v commit=<yes|no> \
--       -f erase-account.sql
--
-- An active account is refused unless `deactivate=yes`: erasing somebody who can still sign in
-- should be a decision, not a side effect. Another module that copied this person's data
-- erases its own for the same account id (README.md).

\set ON_ERROR_STOP on
\if :{?account_id} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: account_id is not given'; END $r$;
\endif
\if :{?by} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: by (who runs this) is not given'; END $r$;
\endif
\if :{?reference} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: reference (the request it answers) is not given'; END $r$;
\endif
\if :{?deactivate} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: deactivate is not given (yes|no)'; END $r$;
\endif
\if :{?commit} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit is not given (yes|no)'; END $r$;
\endif
SELECT :'deactivate' IN ('yes', 'no') AND :'commit' IN ('yes', 'no') AS decided \gset
\if :decided \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: deactivate and commit must each be yes or no'; END $r$;
\endif

BEGIN;
\ir erase-function.sql

SELECT :'deactivate' = 'yes' AS deactivating \gset
\if :deactivating
  UPDATE accounts SET active = 0, updated = extract(epoch FROM now())::bigint
   WHERE account_id = :'account_id';
\endif

SELECT pg_temp.erase_account(:'account_id', 'request', :'by', :'reference');
\echo '== erased'
SELECT account_id, username, basis, erased_by, reference FROM bluetext_erasure.log
 WHERE account_id = :'account_id';

SELECT :'commit' = 'yes' AS committing \gset
\if :committing
  COMMIT;
  \echo 'COMMITTED'
\else
  ROLLBACK;
  \echo 'rolled back (commit=no): nothing changed'
\endif

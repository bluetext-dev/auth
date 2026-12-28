-- **Deactivate an account and revoke its tokens.** Setting `active` to false, through
-- Curity's account API or in the store, stops new sign-ins but doesn't touch what the person
-- already has: an access token still introspects as active, and a refresh token still gives new
-- ones, until it expires. Curity's own mutation for that,
-- `revokeGrantedAuthorizationsByOwner`, isn't part of every licence, so this does it in the store:
-- every delegation and token of the account is marked `revoked`, the status Curity writes when it
-- revokes one itself. A JWT that an api checks by its signature alone still works until it expires.
-- Run it after, or instead of, a deactivation anywhere else.
--
--     psql -U curity -d curity -v ON_ERROR_STOP=1 -v account_id=<id> -v by='<operator>' \
--       -v reference='<why>' -v commit=<yes|no> -f deactivate-account.sql
--
-- Delegations and tokens are matched on both the account id and the username, since which one is
-- the subject depends on the system's `subject` choice.

\set ON_ERROR_STOP on
\if :{?account_id} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: account_id is not given'; END $r$;
\endif
\if :{?by} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: by (who runs this) is not given'; END $r$;
\endif
\if :{?reference} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: reference (why) is not given'; END $r$;
\endif
\if :{?commit} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit is not given (yes|no)'; END $r$;
\endif
SELECT :'commit' IN ('yes', 'no') AS decided \gset
\if :decided \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit must be yes or no'; END $r$;
\endif

BEGIN;
CREATE SCHEMA IF NOT EXISTS bluetext_deactivation;
CREATE TABLE IF NOT EXISTS bluetext_deactivation.log (
  account_id     VARCHAR(64) NOT NULL,
  username       VARCHAR(64) NOT NULL,
  deactivated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  delegations    INT         NOT NULL,
  tokens         INT         NOT NULL,
  deactivated_by TEXT        NOT NULL,
  reference      TEXT        NOT NULL
);
SELECT set_config('deactivate.account', :'account_id', true),
       set_config('deactivate.by', :'by', true),
       set_config('deactivate.reference', :'reference', true);

DO $deact$
DECLARE
  target VARCHAR := current_setting('deactivate.account');
  name   VARCHAR;
  keys   VARCHAR[];
  d      INT;
  t      INT;
BEGIN
  SELECT username INTO name FROM accounts WHERE account_id = target;
  IF name IS NULL THEN
    RAISE EXCEPTION 'refused: no account %', target;
  END IF;
  keys := ARRAY[target, name];
  UPDATE accounts SET active = 0, updated = extract(epoch FROM now())::bigint WHERE account_id = target;
  UPDATE tokens SET status = 'revoked'
   WHERE status <> 'revoked'
     AND (subject = ANY (keys) OR delegations_id IN (SELECT id FROM delegations WHERE owner = ANY (keys)));
  GET DIAGNOSTICS t = ROW_COUNT;
  UPDATE delegations SET status = 'revoked' WHERE status <> 'revoked' AND owner = ANY (keys);
  GET DIAGNOSTICS d = ROW_COUNT;
  INSERT INTO bluetext_deactivation.log (account_id, username, delegations, tokens, deactivated_by, reference)
  VALUES (target, name, d, t, current_setting('deactivate.by'), current_setting('deactivate.reference'));
  RAISE NOTICE 'deactivated %: % delegation(s) and % token(s) revoked', name, d, t;
END
$deact$;

SELECT :'commit' = 'yes' AS committing \gset
\if :committing
  COMMIT;
  \echo 'COMMITTED'
\else
  ROLLBACK;
  \echo 'rolled back (commit=no): nothing changed'
\endif

-- **The first admin of a store, once.** A system names the account in this module's inputs
-- `bootstrap-admin-username` and `bootstrap-admin-email`, for production only (development has the
-- seeded `alice`). An operator runs this script with those values. Running it again changes nothing.
--
--     psql -U curity -d curity -v ON_ERROR_STOP=1 -v username=<name> -v email=<address> \
--       -v commit=<yes|no> -f bootstrap-admin.sql
--
-- **No password, and no secret anywhere.** The account is created with its address confirmed and
-- without a password. Its owner starts with "Forgot password" on the sign-in page, which mails a
-- link, and chooses a password there. If the system asks for a second step, they set it up at the
-- first sign-in.
--
-- **Once per store**, recorded in `bluetext_bootstrap.log`: after that it does nothing, so
-- deactivating every admin, for example after a break-in, is not undone by running it again. A store
-- that already has an active admin but no record is recorded as such and left alone.
--
-- **An existing account is adopted only if it is the named one**: the username, the same address,
-- and verified (active). Anything else is refused with the reason.

\set ON_ERROR_STOP on
\if :{?username} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: username is not given'; END $r$;
\endif
\if :{?email} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: email is not given'; END $r$;
\endif
\if :{?commit} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit is not given (yes|no)'; END $r$;
\endif
SELECT :'commit' IN ('yes', 'no') AS decided \gset
\if :decided \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit must be yes or no'; END $r$;
\endif

BEGIN;
CREATE SCHEMA IF NOT EXISTS bluetext_bootstrap;
CREATE TABLE IF NOT EXISTS bluetext_bootstrap.log (
  store         TEXT        PRIMARY KEY DEFAULT 'this',
  account_id    VARCHAR(64),
  username      VARCHAR(64),
  bootstrapped  TIMESTAMPTZ NOT NULL DEFAULT now(),
  outcome       VARCHAR(16) NOT NULL CHECK (outcome IN ('created', 'adopted', 'existing-admin'))
);

-- psql substitutes no variable inside a dollar-quoted body, so the two reach it as settings
-- local to this transaction.
SELECT set_config('bootstrap.username', :'username', true), set_config('bootstrap.email', :'email', true);

DO $boot$
DECLARE
  name  TEXT := current_setting('bootstrap.username');
  addr  TEXT := lower(current_setting('bootstrap.email'));
  existing accounts%ROWTYPE;
  admin TEXT;
  id    VARCHAR;
BEGIN
  -- **An empty name means "no first admin here"**, so a system can answer every environment
  -- (`{ production = "admin", _default = "" }`) and nothing happens where it named nobody.
  IF name = '' THEN
    RAISE NOTICE 'bootstrap: no first admin is named for this environment; nothing to do';
    RETURN;
  END IF;
  IF EXISTS (SELECT 1 FROM bluetext_bootstrap.log) THEN
    RAISE NOTICE 'bootstrap: already done for this store; nothing to do';
    RETURN;
  END IF;
  -- The rule a username follows here: the part of an address before the @, in lowercase.
  IF name !~ '^[a-z0-9!#$%&''*/=?^_`{|}~-]+(\.[a-z0-9!#$%&''*/=?^_`{|}~-]+)*$' OR length(name) > 64 THEN
    RAISE EXCEPTION 'refused: % is not a lowercase local part', name;
  END IF;
  IF addr !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' THEN
    RAISE EXCEPTION 'refused: % is not an email address', addr;
  END IF;

  SELECT username INTO admin FROM accounts
   WHERE active <> 0 AND attributes -> 'roles' @> '[{"value": "admin"}]' LIMIT 1;
  IF admin IS NOT NULL THEN
    INSERT INTO bluetext_bootstrap.log (username, outcome) VALUES (admin, 'existing-admin');
    RAISE NOTICE 'bootstrap: % already holds admin; recorded, nothing granted', admin;
    RETURN;
  END IF;

  SELECT * INTO existing FROM accounts WHERE username = name AND tenant_id IS NULL;
  IF FOUND THEN
    IF lower(coalesce(existing.email, '')) <> addr THEN
      RAISE EXCEPTION 'refused: an account % exists with a different address; not adopted', name;
    END IF;
    IF existing.active = 0 THEN
      RAISE EXCEPTION 'refused: account % exists but is not verified or is deactivated; not adopted', name;
    END IF;
    UPDATE accounts
       SET attributes = jsonb_set(attributes, '{roles}', '[{"value": "admin"}, {"value": "operator"}]'::jsonb, true),
           updated = extract(epoch FROM now())::bigint
     WHERE account_id = existing.account_id;
    INSERT INTO bluetext_bootstrap.log (account_id, username, outcome) VALUES (existing.account_id, name, 'adopted');
    RAISE NOTICE 'bootstrap: adopted % as admin and operator', name;
    RETURN;
  END IF;

  INSERT INTO accounts (username, email, active, attributes, created, updated)
  VALUES (name, addr, 1, '{"roles": [{"value": "admin"}, {"value": "operator"}]}'::jsonb,
          extract(epoch FROM now())::bigint, extract(epoch FROM now())::bigint)
  RETURNING account_id INTO id;
  INSERT INTO bluetext_bootstrap.log (account_id, username, outcome) VALUES (id, name, 'created');
  RAISE NOTICE 'bootstrap: created % (%), admin and operator, no password: sign in with "Forgot password"', name, addr;
END
$boot$;

SELECT :'commit' = 'yes' AS committing \gset
\if :committing
  COMMIT;
  \echo 'COMMITTED'
\else
  ROLLBACK;
  \echo 'rolled back (commit=no): nothing changed'
\endif

-- **Test users for a test identity server**: accounts an operator makes, with a password each and
-- attributes the server's `account-claim`s turn into token claims. Only for a server that exists
-- to be tested against, whose passwords are given to every tester.
--
-- The users file is JSON, never committed, mode 600, placed in the postgres pod and read here
-- with `pg_read_file`, so no password is ever on a command line:
--
--     kubectl exec -i auth-postgres-0 -- sh -c \
--       'cat > /tmp/test-users.json && chown postgres /tmp/test-users.json && chmod 600 /tmp/test-users.json' \
--       < test-users.json
--     kubectl exec -i auth-postgres-0 -- psql -U curity -d curity -v ON_ERROR_STOP=1 \
--       -v commit=<yes|no> < seed-users.sql
--     kubectl exec auth-postgres-0 -- rm /tmp/test-users.json
--
-- Each entry has "username", "givenName", "familyName", "password" and the attributes, for example
-- "role": "editor", "teams": ["design"]. Every key other than username, the two names and
-- password becomes an account attribute as written. A user that exists already is left as it is and
-- reported: running this twice changes nothing.

\set ON_ERROR_STOP on
\if :{?commit} \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit is not given (yes|no)'; END $r$;
\endif
SELECT :'commit' IN ('yes', 'no') AS decided \gset
\if :decided \else
  DO $r$ BEGIN RAISE EXCEPTION 'refused: commit must be yes or no'; END $r$;
\endif

BEGIN;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $seed$
DECLARE
  users jsonb := pg_read_file('/tmp/test-users.json')::jsonb;
  u jsonb;
  name text;
  attributes jsonb;
  made int := 0;
  kept int := 0;
BEGIN
  IF jsonb_typeof(users) <> 'array' THEN
    RAISE EXCEPTION 'refused: the users file is not a JSON list';
  END IF;
  FOR u IN SELECT * FROM jsonb_array_elements(users) LOOP
    name := u->>'username';
    IF name IS NULL OR u->>'password' IS NULL OR length(u->>'password') < 15 THEN
      RAISE EXCEPTION 'refused: every user needs a username and a password of at least 15 characters (%)', coalesce(name, '?');
    END IF;
    IF EXISTS (SELECT 1 FROM accounts WHERE username = name AND tenant_id IS NULL) THEN
      RAISE NOTICE 'kept: % exists already', name;
      kept := kept + 1;
      CONTINUE;
    END IF;
    attributes := (u - 'username' - 'givenName' - 'familyName' - 'password')
      || jsonb_build_object('name', jsonb_strip_nulls(jsonb_build_object(
           'givenName', u->>'givenName', 'familyName', u->>'familyName')));
    INSERT INTO accounts (username, active, attributes, created, updated)
    VALUES (name, 1, attributes, extract(epoch FROM now())::bigint, extract(epoch FROM now())::bigint);
    INSERT INTO credentials (subject, password, attributes, created, updated)
    VALUES (name, crypt(u->>'password', gen_salt('bf', 10)), '{}'::jsonb, now(), now());
    made := made + 1;
  END LOOP;
  RAISE NOTICE 'test users: % made, % kept', made, kept;
END
$seed$;

SELECT :'commit' = 'yes' AS committing \gset
\if :committing
  COMMIT;
  \echo 'COMMITTED'
\else
  ROLLBACK;
  \echo 'rolled back (commit=no): nothing changed'
\endif

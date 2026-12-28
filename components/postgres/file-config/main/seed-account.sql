-- **The seed account**: `alice`, an admin to sign in with in development. It runs after the schema, the
-- first time the database starts, and the password is made by the deploy.
--
-- In SQL and not through Curity's user API, because that API admits only an admin and there is none
-- yet.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Base32, uppercase and without padding, which is how Curity stores the secret of an authenticator
-- app. The function belongs to the session, so nothing is left behind.
CREATE FUNCTION pg_temp.base32(b bytea) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $f$
DECLARE
  alphabet CONSTANT text := 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  out text := '';
  buffer bigint := 0;
  bits int := 0;
BEGIN
  FOR i IN 0 .. length(b) - 1 LOOP
    buffer := (buffer << 8) | get_byte(b, i);
    bits := bits + 8;
    WHILE bits >= 5 LOOP
      out := out || substr(alphabet, ((buffer >> (bits - 5)) & 31)::int + 1, 1);
      bits := bits - 5;
    END LOOP;
    buffer := buffer & ((1::bigint << bits) - 1);
  END LOOP;
  IF bits > 0 THEN
    out := out || substr(alphabet, ((buffer << (5 - bits)) & 31)::int + 1, 1);
  END IF;
  RETURN out;
END
$f$;

-- Everything below happens only where `seed-account` is true (module.toml), which is in development.
DO $seed$
BEGIN
IF $bt{{ value::seed-account }} THEN

-- `rtrim`, so that a line break at the end of the file doesn't become a part of the password.
INSERT INTO accounts (username, email, active, attributes, created, updated)
VALUES (
  'alice',
  'alice@test.local',
  1,
  -- An admin, so that what only admins may do can be tried in development. Each role is an object with
  -- a `value`: Curity ignores a role that is a bare string.
  '{"name": {"givenName": "Alice", "familyName": "Test"}, "roles": [{"value": "admin"}, {"value": "operator"}]}'::jsonb,
  -- Seconds, as Curity itself writes them.
  extract(epoch from now())::bigint,
  extract(epoch from now())::bigint
)
ON CONFLICT (username) WHERE tenant_id IS NULL DO NOTHING;

-- Passwords have a table of their own, with the username as the key.
INSERT INTO credentials (subject, password, attributes, created, updated)
VALUES (
  'alice',
  crypt(rtrim(pg_read_file('/run/secrets/seed-account-password'), E'\n'), gen_salt('bf', 10)),
  '{}'::jsonb,
  now(),
  now()
)
ON CONFLICT (subject) WHERE tenant_id IS NULL DO NOTHING;

-- An account that was already there keeps what it has, and gets the roles only if it has none.
UPDATE accounts
   SET attributes = jsonb_set(attributes, '{roles}', '[{"value": "admin"}, {"value": "operator"}]'::jsonb, true),
       updated    = extract(epoch from now())::bigint
 WHERE username = 'alice'
   AND NOT (attributes ? 'roles');

-- **alice already has an authenticator app**, so that a script can sign in where a second factor is
-- asked for. The secret is made from the password, `base32(HMAC-SHA1(password, "bluetext-seed-totp"))`,
-- so there is no second secret to keep, and a script can work it out from the same password.
--
-- The rows have the shape that Curity writes when somebody sets one up: a device, its key in a
-- bucket, and the factor on the account. An alice who already has a device keeps it.
IF NOT EXISTS (SELECT 1 FROM devices d JOIN accounts a ON d.account_id = a.account_id
                WHERE a.username = 'alice') THEN
  WITH alice AS (
    SELECT account_id FROM accounts WHERE username = 'alice'
  ), device AS (
    INSERT INTO devices (id, device_id, account_id, owner, device_type, attributes, created, updated)
    SELECT gen_random_uuid()::text, gen_random_uuid()::text, account_id, account_id, 'idsvr-totp',
           '{"schemas": ["urn:se:curity:scim:2.0:Devices"]}'::jsonb,
           extract(epoch from now())::bigint, extract(epoch from now())::bigint
      FROM alice
    RETURNING device_id
  )
  INSERT INTO buckets (subject, purpose, attributes, created, updated)
  SELECT device_id, 'totp_key_store',
         -- pgcrypto's `hmac` takes the message first and the key second.
         jsonb_build_object('totp_key', pg_temp.base32(hmac(
           'bluetext-seed-totp', rtrim(pg_read_file('/run/secrets/seed-account-password'), E'\n'), 'sha1'))),
         now(), now()
    FROM device;

  UPDATE accounts
     SET attributes = jsonb_set(attributes, '{mfaOptIn}', jsonb_build_object('registeredFactors',
           jsonb_build_object('factors', jsonb_build_array(jsonb_build_object(
             'acr', 'urn:se:curity:authentication:totp:totp1',
             'changedAt', extract(epoch from now())::bigint,
             'expectedUserName', 'alice')))), true),
         updated = extract(epoch from now())::bigint
   WHERE username = 'alice';
END IF;
END IF;
END
$seed$;

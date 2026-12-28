-- **What erasing one account does**, shared by `erase-account.sql` (on request) and
-- `erase-expired.sql` (after the retention period). Included with `\ir`, created in `pg_temp`,
-- so nothing is left behind in the store but the emptied rows and the log.
--
-- **The row stays, emptied.** `accounts` keeps `account_id`, `username`, `created` and
-- `active = 0`, so the username is never registered again and every reference to the id still
-- resolves; `email`, `phone` and `attributes` are wiped, the last to
-- `{"erased": {"at": <epoch>}}`. By default the username is the email address, so then the address
-- stays (README.md). A system that keeps usernames should say so in its privacy policy. Removed outright is everything else Curity keeps for a person: the credential,
-- devices and the buckets keyed to them (TOTP keys, used codes), delegations and their tokens,
-- linked accounts and account-resource relations. Curity's `audit` is kept. Sessions are opaque
-- and expire on their own.
--
-- Some columns hold the username and some the account id, depending on the table and on the
-- system's `subject` choice, so they are matched on both.

CREATE SCHEMA IF NOT EXISTS bluetext_erasure;
CREATE TABLE IF NOT EXISTS bluetext_erasure.log (
  account_id VARCHAR(64)  PRIMARY KEY,
  username   VARCHAR(64)  NOT NULL,
  erased_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  basis      VARCHAR(16)  NOT NULL CHECK (basis IN ('request', 'retention')),
  erased_by  TEXT         NOT NULL,
  reference  TEXT
);

CREATE FUNCTION pg_temp.erase_account(target VARCHAR, why VARCHAR, who TEXT, ref TEXT)
RETURNS VOID LANGUAGE plpgsql AS $erase$
DECLARE
  name VARCHAR;
  keys VARCHAR[];
BEGIN
  SELECT username INTO name FROM accounts WHERE account_id = target;
  IF name IS NULL THEN
    RAISE EXCEPTION 'refused: no account %', target;
  END IF;
  IF EXISTS (SELECT 1 FROM bluetext_erasure.log WHERE account_id = target) THEN
    RAISE EXCEPTION 'refused: account % was erased already', target;
  END IF;
  IF EXISTS (SELECT 1 FROM accounts WHERE account_id = target AND active <> 0) THEN
    RAISE EXCEPTION 'refused: account % is active; deactivate it first', target;
  END IF;
  keys := ARRAY[target, name];

  DELETE FROM buckets WHERE subject IN (SELECT device_id FROM devices WHERE account_id = ANY (keys))
                         OR subject = ANY (keys);
  DELETE FROM devices WHERE account_id = ANY (keys) OR owner = ANY (keys);
  DELETE FROM tokens WHERE subject = ANY (keys)
                        OR delegations_id IN (SELECT id FROM delegations WHERE owner = ANY (keys));
  DELETE FROM delegations WHERE owner = ANY (keys);
  DELETE FROM credentials WHERE subject = ANY (keys);
  DELETE FROM linked_accounts WHERE account_id = ANY (keys) OR linked_account_id = ANY (keys);
  DELETE FROM account_resource_relations WHERE account_id = ANY (keys);

  UPDATE accounts
     SET email = NULL,
         phone = NULL,
         attributes = jsonb_build_object('erased', jsonb_build_object('at', extract(epoch FROM now())::bigint)),
         active = 0,
         updated = extract(epoch FROM now())::bigint
   WHERE account_id = target;

  INSERT INTO bluetext_erasure.log (account_id, username, basis, erased_by, reference)
  VALUES (target, name, why, who, ref);
END
$erase$;

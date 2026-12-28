-- **Usernames and email addresses match whatever their case.** Runs after Curity's schema, the first
-- time the database starts. The three columns a person is found by get a collation that ignores case:
-- `Alice` finds the account `alice`, and nobody can register `ALICE` beside it.
--
-- A collation rather than the type `citext`: Curity sends its parameters as `varchar`, and comparing
-- `citext` with `varchar` doesn't ignore case.
--
-- The other half is in the renderer. The username would otherwise travel on in tokens as it was
-- typed, so it is set to its stored form once the person has signed in.

CREATE COLLATION IF NOT EXISTS case_insensitive (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
ALTER TABLE accounts    ALTER COLUMN username TYPE VARCHAR(64) COLLATE case_insensitive;
ALTER TABLE accounts    ALTER COLUMN email    TYPE VARCHAR(64) COLLATE case_insensitive;
ALTER TABLE credentials ALTER COLUMN subject  TYPE VARCHAR(64) COLLATE case_insensitive;

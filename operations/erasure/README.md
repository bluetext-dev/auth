# Erasing an account

An account is **deactivated, not deleted**. Its personal data is **erased** on request (GDPR
Art. 17), or once it has been deactivated longer than the system keeps such accounts
(Art. 5(1)(e)).

## What erasing does

The account row stays, emptied: `account_id`, `username`, `created`, `active = 0`. So the username
is never registered again, and every reference to the id still resolves.

**By default the username is the email address**, so the address stays in the row, and in the logs of
these scripts. That is personal data. Where it has to go as well, use usernames that aren't addresses
(`registration` with `username-is-email = false`), or write another value over `username` in the row
and in the logs after erasing. A system that keeps usernames should say so in its privacy policy.

Everything else Curity keeps for the person goes: email, phone and profile attributes (replaced by
`{"erased": {"at": <epoch>}}`), the password, authenticator devices and their TOTP keys,
delegations and tokens, linked accounts, and account-resource relations. Curity's `audit` is kept.
Each erasure is written to `bluetext_erasure.log` in the same transaction: id, username, when, on
request or after the retention period, by whom, and for which request.

## Who runs it, and how

An operator, with the store's admin credential. Both scripts are one transaction, committed only
with `commit=yes`, and refuse anything undecided. With `commit=no` they show what they would do and
change nothing.

**On request:**

    psql -U curity -d curity -v ON_ERROR_STOP=1 -v account_id=<id> -v by='<operator>' \
      -v reference='<request or ticket>' -v deactivate=<yes|no> -v commit=<yes|no> \
      -f erase-account.sql

It refuses an active account unless `deactivate=yes`, and an account that is erased already.

**After the retention period**, which is the system's answer to this module's
`deactivated-retention` input:

    psql -U curity -d curity -v ON_ERROR_STOP=1 -v retention='<365 days|never>' \
      -v by='<operator>' -v commit=<yes|no> -f erase-expired.sql

Curity records no deactivation date, so the script keeps its own in
`bluetext_erasure.inactive_since`: the clock starts at the first run that sees an account inactive,
and an account that is activated again in between is forgotten.

## Every module that copied the person

These scripts reach only this store. A module or component that copied a person's data must erase
its own copy for the same account id.

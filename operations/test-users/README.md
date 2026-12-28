# A test identity server

For a server that exists to be tested against, for example by people who write a client for it, whose
test users' passwords are given to every one of them. Make it a system of its own that composes this module:
its own Curity, account store, keys and host name, and no sign-in through another provider.

## What the system contributes (in its `modules/auth.toml`)

    [[file-config.curity.brand]]                  # "TEST" in the name and on the sign-in page
    name = "Acme TEST identity server"
    logo = "data:…"

    [[file-config.curity.registration]]
    username-is-email = false
    self-registration = false                     # accounts come only from seed-users.sql

    [[file-config.curity.scope]]
    id = "data"

    [[file-config.curity.account-claim]]          # one per claim, read from the account attribute
    name  = "role"
    scope = "data"

    [[file-config.curity.oauth-client]]
    id             = "test-apps"
    authentication = "none"
    proof-key      = { required = true, disallowed-methods = ["plain"] }
    redirect-uris  = ["http://localhost:3000/callback"]
    audience       = "<the api's audience>"
    scopes         = ["openid", "profile", "data"]
    capabilities   = ["code"]

Leave out `sign-in-floor` and `subject`: a required second step needs sign-up to be open, and
account claims need the default subject. The renderer refuses both combinations.

## Seeding the users

`seed-users.sql` reads a JSON list of users from inside the postgres pod; its header has the three
commands. It makes each user that doesn't exist yet, with the password hashed as Curity reads it,
and stores every other key as an account attribute.

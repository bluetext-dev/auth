# auth

The bluetext module for accounts and sign-in. It gives a system two components:

- `curity`, a [Curity Identity Server](https://curity.io) that signs people in with OpenID Connect
  and issues tokens. It comes with pages for creating an account, signing in, forgotten passwords
  and usernames, authenticator apps and recovery codes.
- `postgres`, the PostgreSQL database that Curity keeps accounts, tokens and sessions in.

You say what your system needs (a client for a page, a logo, a sender for mail) in a few lines of
TOML, and the module writes Curity's configuration from it.

## Using it

A system composes the module with a file `modules/auth.toml`:

```toml
[source]
git = "https://github.com/bluetext-dev/auth.git"
rev = "<the commit to build>"

[[file-config.curity.oauth-client]]
id                        = "my-page"
authentication            = "secret"
redirect-uris             = ["https://app.example.com/"]
post-logout-redirect-uris = ["https://app.example.com"]
audience                  = "my-page"
scopes                    = ["openid", "profile"]
capabilities              = ["code"]

[[file-config.curity.authentication-redirect]]
origin         = "https://app.example.com"
default-logout = true

[[file-config.curity.email]]
sender              = "no-reply@example.com"
verify-registration = true
```

`b module add auth https://github.com/bluetext-dev/auth.git` writes the `[source]` part for you.

**By default anybody can create an account**, the username is the email address, and nobody has to
confirm it. `registration` and `email` below change that.

It hands its mail to the [`communication`](https://github.com/bluetext-dev/communication) module, so
the system needs that one too. The [`gateway`](https://github.com/bluetext-dev/gateway) module keeps
the tokens away from the page. The [todo app](https://github.com/bluetext-dev/todo) is a whole
system that uses all three.

Outside production that module catches the mail in a web inbox without a login. Anybody who can reach
the inbox can ask for a new password for any account and open the link. So don't keep real accounts
in an environment that catches its mail, or don't let the internet reach it.

### Curity's licence

The Curity Identity Server is a product of Curity AB and isn't a part of this repository. A deploy
fetches its image from Curity's own registry, and it doesn't start without a licence file from
Curity.

For development, testing and learning, use
[`curity-development-license.json`](curity-development-license.json), which we publish with Curity's
permission. It covers this module as it comes, but not authenticator apps or the SAML identity
provider, and it expires on 21 February 2027. In your system's folder, store it once:

```sh
b module sync
b secret set local <system>/auth-curity/main/license/default < modules/repos/auth/curity-development-license.json
```

When it has expired, see if a newer version of this module has a newer one, or get
[Curity's free trial](https://developer.curity.io/free-trial/), which lasts 14 days.

It isn't for production. There, and for the two parts it doesn't cover, you need a licence of your
own from Curity. Keep that file out of Git, and store only its `License` field:

```sh
jq '{License}' license.json | b secret set <deploy config> <system>/auth-curity/main/license/default
```

A Curity licence names the features it covers. Three parts of this module's configuration are there
only when a system asks for them, so your own licence has to cover them only then:

| Part | A system asks for it with |
|---|---|
| Authenticator apps and multi-factor authentication | `sign-in = "password-and-authenticator-app"` on a client, on a SAML service or as the `sign-in-floor` |
| The SAML identity provider | a `saml-service-provider` |
| The account management API (GraphQL), where admins change accounts | a client with the scope `user_management_admin` |

[Curity's list of plans](https://curity.io/product/plans/) doesn't count any of the three among what
the free Community Edition includes. We haven't tested the module with a Community licence.

### What a system can say

Each of these is a table `[[file-config.curity.<name>]]` in `modules/auth.toml`. A component can
write the same table in its own `component.toml`, as
`[[file-config-contributions.auth-curity.<name>]]`.

| Name | What it says |
|---|---|
| `oauth-client` | A page, command line tool or service that signs people in or takes tokens: how it proves itself, where it may be sent back to, its scopes and how long its tokens last. |
| `authentication-redirect` | An address that a person may be sent back to after signing in or out. |
| `scope` | A scope that clients may ask for. |
| `account-claim` | A claim in the tokens that is read from an attribute of the account. |
| `brand` | The name, the logo and the colours of the pages and the mails. |
| `terms` | A document that a person agrees to when creating an account. |
| `registration` | Whether anybody may create an account, which is the default, and whether the username is the email address (the default) or a name of its own. |
| `email` | Who the mail is from, and whether a new account has to confirm its address. Without it no mail is sent and no address is confirmed. |
| `sign-in-floor` | The least that every sign-in demands: a password, or a password and an authenticator app. |
| `enrolment-notes` | Your own words on the pages where an authenticator app is set up. |
| `subject` | What a token calls the person: the username, or the account's permanent id. |
| `access-token` | Whether access tokens are opaque, which is the default, or JWTs. |
| `account-deletion` | Whether an admin may delete an account. The default is to deactivate it. |
| `upstream-oidc` | Another OpenID Connect provider to sign in through, such as Entra ID or Google. |
| `saml-service-provider` | A service that trusts this server's SAML sign-in. |

The program also takes `token-handler` and `encryption-key`, for the token handler that is built into
Curity. The `gateway` module needs neither. `mail-catcher` is the module's own: it says whether the
pages link to the web inbox.

**If a SAML service knows people by an address** (`subject-domain` or `nameid-domain`), set
`username-is-email = false` and `usernames-are-local-parts = true` in `registration`. The server makes
the address by adding the domain to the username, and a username that already contains an `@` is sent
as it is. Without that rule somebody could register another person's address as their username.

The fields of each one are described at the top of
[main.rs](src/components/curity/renderer/src/main.rs). A field that doesn't exist, or two answers
that contradict each other, stop the deploy with a message.

### Values for your own operations

The module has three inputs for `[values]`. No deploy reads them. They are where a system writes
down what its operator uses with the scripts below:

| Input | What it is |
|---|---|
| `deactivated-retention` | How long a deactivated account is kept before its personal data is erased, such as `"365 days"`, or `never`. |
| `bootstrap-admin-username`, `bootstrap-admin-email` | The first admin of a new production database. |

The first admin has a plain username, not an address, so it can sign in only where `registration` says
`username-is-email = false`.

In development the database starts with an admin called `alice`, whose password the deploy makes. No
other environment has that account. It too is a plain username, so the same rule applies.

### What to know before production

- **`postgres/db` is full control.** A component that links it can read and change every account,
  password hash and session. Link it only from what has to have that, such as an admin api that
  erases accounts.
- **The mail server has to offer STARTTLS.** Curity uses encryption when the server offers it but
  doesn't insist. Somebody who can change the traffic between the two could remove the offer and read
  the mail and the login.

## Operations

[operations](operations) holds the scripts and instructions for what an operator does by hand:

- [bootstrap](operations/bootstrap/bootstrap-admin.sql): make the first admin.
- [accounts](operations/accounts/set-name.md): set the name on an account.
- [admin-confirm](operations/admin-confirm/README.md): confirm an account for somebody who never got
  the code.
- [deactivation](operations/deactivation/deactivate-account.sql): deactivate an account.
- [erasure](operations/erasure/README.md): erase a person's data, on request or after the retention
  period.
- [test-users](operations/test-users/README.md): run a server of its own with test users.
- [upstream-keystore](operations/upstream-keystore): make the key for an `upstream-oidc` provider.

## Building and testing

The repository holds its own test system in `systems/fixture`, which builds the module from the tree
around it. You need [`b`](https://docs.bluetext.dev) and Rust:

```sh
cd systems/fixture
b module sync
b generate
b validate
cargo test
```

That also runs the tests of the program that writes Curity's configuration. They need
[Node.js](https://nodejs.org), which runs the scripts in that configuration, and `xmllint`, which
comes with macOS and is in the package `libxml2-utils` on Ubuntu and Debian. If Docker has the
image of the Curity Identity Server, they also check the configuration against Curity's own schemas.
To run them alone:

```sh
cd src/components/curity/renderer
cargo test
```

## Reporting a vulnerability

Report it privately, not in an issue: open this repository's **Security** tab and choose **Report a
vulnerability**. Say what you did, what happened and what you expected.

## License

[Business Source License 1.1](LICENSE), the same as bluetext itself. Development, testing and
evaluation are free for everyone. Production use is free below EUR 1,000,000 in yearly revenue, for
non-profits and in education, but never for government bodies. [LICENSE](LICENSE) has the exact
terms, and [CONTRIBUTING.md](CONTRIBUTING.md) says what a contribution grants.

A few files come from others and keep their own terms. [NOTICE](NOTICE) lists them.

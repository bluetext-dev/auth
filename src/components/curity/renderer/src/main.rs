//! **The renderer of the identity server's configuration.**
//!
//! A component that uses this module contributes an OAuth client, a sender for mail or a brand, and
//! never has to know that Curity reads XML. The deploy collects the contributions, fills in each
//! one's `value::` references where it was written, and hands them here beside the provider's
//! `config.xml`. This writes the merged file to stdout, still with the provider's own `$bt{{ … }}`
//! references in it, which the deploy fills in afterwards.
//!
//! **The XML is edited as text, not parsed and written again**, so the comments, the order of the
//! attributes and every line nobody contributed to stay as they are. Each construct is written as
//! lines and put in before its parent's closing tag.
//!
//! **The same contributions always give the same bytes**, since `apply` compares them: contributors
//! are walked in the order of their ids, and each one's constructs in the order it wrote them.
//!
//! **A refusal is a non-zero exit with the reason on stderr.** The deploy shows it, and nothing has
//! been applied by then.

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use serde::Deserialize;

/// One contributor's constructs, as its `[file-config-contributions.<this>]` table wrote
/// them.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Contribution {
    #[serde(default)]
    oauth_client: Vec<OauthClient>,
    #[serde(default)]
    token_handler: Vec<TokenHandler>,
    #[serde(default)]
    encryption_key: Vec<EncryptionKey>,
    #[serde(default)]
    authentication_redirect: Vec<AuthenticationRedirect>,
    #[serde(default)]
    scope: Vec<Scope>,
    #[serde(default)]
    saml_service_provider: Vec<SamlServiceProvider>,
    #[serde(default)]
    brand: Vec<Brand>,
    #[serde(default)]
    terms: Vec<Term>,
    #[serde(default)]
    registration: Vec<Registration>,
    #[serde(default)]
    email: Vec<Email>,
    #[serde(default)]
    sign_in_floor: Vec<SignInFloor>,
    #[serde(default)]
    subject: Vec<Subject>,
    #[serde(default)]
    account_deletion: Vec<AccountDeletion>,
    #[serde(default)]
    access_token: Vec<AccessToken>,
    #[serde(default)]
    enrolment_notes: Vec<EnrolmentNotes>,
    #[serde(default)]
    mail_catcher: Vec<MailCatcher>,
    #[serde(default)]
    account_claim: Vec<AccountClaim>,
    #[serde(default)]
    upstream_oidc: Vec<UpstreamOidc>,
}

/// **A claim read straight from an account attribute**, such as `role` or `region`. The value is
/// the attribute as the account holds it: a string stays a string, a list a list. The claim is
/// listed in the scope it names, which a contribution must declare with `scope`, and goes into both
/// the access token and the id token, since an api reads the one and a page the other.
///
/// Refused beside an account-id `subject`: that server's claims come from a script that passes only
/// the account's standard fields.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct AccountClaim {
    /// The claim's name in tokens.
    name: String,
    /// The account attribute it reads; the claim's own name when absent.
    attribute: Option<String>,
    /// The contributed scope that carries it.
    scope: String,
}

/// **The mail catcher a system's mail ends in outside production.** Where one is in use, the pages
/// that say a mail was sent link to it. The module says where one is in use, and the files read its
/// address off `config::origin`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct MailCatcher {
    in_use: InUse,
}

/// A yes or no that comes from a value, which a contribution carries as text.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum InUse {
    True,
    False,
}

/// **A system's words on the two enrolment pages where people stop.** An authenticator app is
/// registered only when the recovery codes are confirmed, on the page after the QR code. People who
/// scan the code believe they are done, leave, and have to start again next time. So a system can
/// say so on those two pages: its words go in front of the vendor's own line, and a system that
/// says nothing keeps the vendor's.
///
/// **Plain text only**: the text reaches the page unescaped, so markup and the characters a
/// properties file treats specially are refused. Zero or one contributor.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct EnrolmentNotes {
    /// Before the QR code: that the setup is not finished until the codes are confirmed.
    authenticator: Option<String>,
    /// On the recovery-codes page: why saving them matters.
    recovery_codes: Option<String>,
}

/// **Whether an admin may delete an account.** The base says no, and a person is removed by
/// deactivating the account instead, because that can be undone and because records that name the
/// account keep resolving. Where `sub` is the username, a deletion would also hand the name, and
/// every record kept under it, to a newcomer. A system that wants deletion says so here, and only
/// then does the admin group's `allows` gain `<delete/>`. Zero or one contributor.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct AccountDeletion {
    allowed: bool,
}

/// **Whether the access token is a JWT the api validates itself, or a reference it introspects.**
/// The base's answer is the reference (opaque): a token handler or an api introspects it, and
/// revoking it takes effect at once. `jwt` sets the token service's `access-token-as-jwt`, signed
/// by the same key as the id token and carrying the claims the default mapper puts in the access
/// token. A JWT is valid until it expires whatever is revoked, so `access-token-ttl` is how long a
/// revoked one still works. Zero or one contributor.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct AccessToken {
    format: AccessTokenFormat,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum AccessTokenFormat {
    Opaque,
    Jwt,
}

/// **What the token's `sub` is**: the account's username, which is the default, or its permanent
/// id. OpenID Connect requires that a `sub` is never given to somebody else, and a username freed
/// when its account is deleted can be taken by a newcomer, who would then inherit the old person's
/// records in every system that keeps them by `sub`. The account's id is never used again.
///
/// **A system's choice, zero or one contributor**, because it changes what the subjects a system
/// has already stored mean.
///
/// `account-id` also takes the account's claims from another place (see `account_id_subject`),
/// since the provider that filled them finds accounts by username.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Subject {
    value: SubjectValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SubjectValue {
    Username,
    AccountId,
}

/// **The least that any login on this server demands.** Set once for the server and not client by
/// client, so a client that forgot to ask inherits it. Every OAuth client and SAML party that names
/// no `sign-in` takes this one, and one that names a weaker one is refused.
///
/// **Zero or one contributor**, like `registration`: absent leaves each client's own choice, with
/// the password alone where it makes none.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct SignInFloor {
    sign_in: SignIn,
}

/// **Who this server's mail is from, and what it is used for.**
///
/// The mail goes out through the communication module's `smtp`, reached by `links.mail`: host, port
/// and login arrive on that link, so nothing here names a relay or holds a credential. What a
/// system says is the address its mail comes from, at the domain its relay signs for, and whether a
/// new account must prove its address before it works. The base names no sender, so a server nobody
/// contributes this to sends no mail.
///
/// **What it turns on.** An email provider under `facilities`; the zone's default provider, which
/// "forgot password" and "forgot username" use; a throttler on password reset; and one on the
/// provider, which every message passes, since a sender without a limit is a way to fill somebody
/// else's inbox. Whether sign-up verifies the address is stated separately.
///
/// **TLS is used where the relay offers it, and isn't required.** `enable-tls` is left at its
/// default, so Curity upgrades with STARTTLS wherever the relay has it and speaks plainly to the
/// development mail catcher, which has none. Requiring it (`<tls><start-tls/></tls>`) would need
/// the link's protocol here, which a renderer isn't given. Until it is, somebody who can strip the
/// offer on the way to the relay can read the relay's login.
///
/// **Zero or one contributor**, like `brand`: a server's mail has one sender.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Email {
    /// The address mail is from, such as `no-reply@mail.acme.example`, at the domain the system's
    /// relay signs for. Its domain is also the `Message-ID`'s, so a message doesn't carry the pod's
    /// hostname.
    sender: String,
    /// **Whether a new account must prove its address before it works.** Required, because it
    /// changes what signing up means: the account can't be used until the person has followed the
    /// mail.
    ///
    /// Which address is proved depends on the account. With `username-is-email` it is the username;
    /// without it, it is the address given in a field of its own.
    verify_registration: bool,
    /// **A code in the message, or a link to follow** (default: a code).
    ///
    /// A link has to work as a plain `GET` without a session, since the person may open it on a
    /// phone after signing up on a laptop. Anything that follows links therefore completes the
    /// verification too: a mail scanner, a prefetcher, a link preview.
    ///
    /// A code can't be followed. It is read on whichever device has the mail and typed into the
    /// session that signed up, so the sign-up goes on where it started, and the secret never
    /// appears in a URL, a history or a gateway's log.
    ///
    /// `link` is there because it is one click less, and some products want that.
    #[serde(default)]
    verification: Verification,
    /// **How long a code or link stays good**, in seconds. Curity's default is 1140, which is 19
    /// minutes: short for a person who signs up, is called away and comes back. The most it takes
    /// is 30 days.
    #[serde(default)]
    verification_period: Option<u32>,
    /// **When an unverified account lets go of its username and address**, in seconds. Without it,
    /// a person who mistypes their address holds both for ever and can't sign up again with the
    /// right one.
    #[serde(default)]
    unverified_account_period: Option<u32>,
}

/// **What the verification message carries.**
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Verification {
    /// A one-time code the person types back. The default, because nothing can follow it.
    #[default]
    Code,
    /// A link the person clicks, which anything that follows links may consume first.
    Link,
}

impl Verification {
    /// The value Curity's `account-verification-method` leaf takes for each.
    fn method(self) -> &'static str {
        match self {
            Verification::Code => "totp-email-verification",
            Verification::Link => "email-verification",
        }
    }
}

/// **What an account looks like on this server.**
///
/// In the base the username is the email address (`username-is-email`), which hides the sign-up
/// form's separate email field and makes the account's `emails` attribute the username.
///
/// A system whose people choose a plain name (`alice`) and give their own address separately says
/// `false`. The leaf can't be used where a username isn't an address, and with it Curity silently
/// drops an email that is given.
///
/// **Zero or one contributor**, like `terms`: absent leaves the base's answer.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Registration {
    /// Whether the account's username *is* its email address. `false` gives the sign-up form a
    /// separate email field, which is stored.
    username_is_email: bool,
    /// **Whether anybody may sign up.** `false` takes the account manager's `enable-registration`
    /// out, for a server whose accounts are made by an operator. Default: sign-up stays open.
    #[serde(default = "yes")]
    self_registration: bool,
    /// **Whether sign-up refuses a username that can't be the local part of an address**, the part
    /// before the `@`. A system's choice and not a consequence of `username-is-email = false`.
    /// Refused where usernames are addresses.
    #[serde(default)]
    usernames_are_local_parts: bool,
    /// **Whether sign-up refuses a username that Microsoft Entra ID can't take** as the local part
    /// of a user principal name: ASCII letters, digits, `.`, `-` and `_`, at most 64, no dot first
    /// or last. Narrower than `usernames-are-local-parts` in its characters and wider in allowing
    /// capitals; a server asks for one or the other.
    #[serde(default)]
    usernames_are_upn_local_parts: bool,
}

/// **A document a person agrees to when creating an account.** Whose terms they are is the
/// contributor's, never this module's. They go into the sign-up page's messages in the order they
/// were contributed, from exactly one contributor, since a page asks for one agreement.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Term {
    title: String,
    url: String,
}

/// **Whose server a person thinks they are signing in to.**
///
/// The base carries a plain logo and palette, because a server has to show *something*. A system
/// puts its own here.
///
/// **At most one contributor may claim it**, because a page has one logo. Two are refused by name
/// and not settled by their order.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Brand {
    /// The wordmark, as a `data:` URI, which is why the theme's CSP allows `img-src data:`. Inline,
    /// so the login page fetches nothing from elsewhere.
    logo: String,
    /// The mark for emails, where one differs. Emails are often light where the page is
    /// dark, so this is separate rather than assumed.
    logo_email: Option<String>,
    /// **Palette overrides, added after the module's own stylesheet and not in its place.** The
    /// module's stylesheet carries accessibility fixes that the product's own needs, such as the
    /// password reveal, the boxes for a one-time code and the recovery codes. A system that
    /// replaced it would lose them without noticing.
    theme_css: Option<String>,
    /// **The name an authenticator app shows for this server's one-time codes**, the TOTP issuer. A
    /// person keeps it on their phone as long as they have the account, so it is the system's name
    /// and never the module's. People who registered before a change keep the label they were
    /// given; the issuer plays no part in checking a code.
    name: Option<String>,
}

/// **A party that trusts this server's SAML assertions**, such as Microsoft Entra ID with a
/// federated domain. The profile's endpoint, its signing key and the attributes it can state are
/// the provider's. Which parties it answers is the system's, because trusting a federation is that
/// system's decision.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct SamlServiceProvider {
    /// The party's entity id, which is also the assertion's audience.
    id: String,
    name: String,
    /// Where the browser posts the response.
    assertion_consumer_service: String,
    /// Attributes the assertion states, each one the provider's configuration declares.
    #[serde(default)]
    attributes: Vec<String>,
    nameid_format: Option<String>,
    sign_in: Option<SignIn>,
    /// **The domain that makes the login's subject into the address this party knows the person
    /// by.**
    ///
    /// Entra matches a federated sign-in on `IDPEmail`, which must equal the user's principal name,
    /// and that is always `name@domain`. Where people sign in with a plain username (`alice`), the
    /// address is formed here, as the assertion is written, so that nobody has to store it or type
    /// it.
    ///
    /// Absent where the subject already is the address. A username that contains an `@` passes through
    /// unchanged, so a server where anybody may sign up needs `usernames-are-local-parts` beside this.
    subject_domain: Option<String>,
    /// **A door of its own, answered with an address the account has proved it owns.**
    ///
    /// A door is a SAML profile with its own endpoint and issuer. Entra can federate several
    /// domains to one server, and tells which one a sign-in started from only through the endpoint
    /// it was configured with. So a party naming a domain here gets a profile of its own at
    /// `/saml/sso/<domain>`, whose issuer is that endpoint's metadata URL, and Entra's federation
    /// of the domain is pointed there.
    ///
    /// Usernames are chosen by whoever signs up, so this door never trusts the username for the
    /// address. Its login is `html-mfa` followed by a check of the account's own address: one in
    /// this domain is mailed a code the first time, and again whenever it has changed, and only an
    /// address confirmed that way becomes the subject, in both the NameID and `IDPEmail`. An
    /// account whose address is elsewhere is refused. A username that already names another domain
    /// passes through unchanged, as at every door.
    confirmed_address: Option<String>,
    /// **A door of its own, whose assertion's NameID is the login's subject with this domain
    /// added**, which takes HTTP-Redirect as well as HTTP-POST, as Google Cloud Identity needs.
    ///
    /// Google matches the NameID against the account's primary address (`<username>@<domain>`) and
    /// sends its AuthnRequest by HTTP-Redirect. Entra matches the NameID against
    /// `onPremisesImmutableId`, the bare username, with only `IDPEmail` qualified by
    /// `subject-domain`, and uses HTTP-POST. So a party naming a domain here gets a SAML profile of
    /// its own at `/saml/sso/<domain>` with its own issuer
    /// (`<base-url>/saml/sso/<domain>/metadata`), signing with the base profile's
    /// `default-signing-key`, and answering by `HTTP-POST` to the party's ACS.
    ///
    /// Its login is a copy of the party's `sign-in` authenticator (`html-mfa` for
    /// `password-and-authenticator-app`, `default-authenticator` for `password`) with
    /// `qualify-subject-<slug>` last, after `subject-to-stored-username` and `require-mfa`. The
    /// second factor still finds the account by its bare username, and the subject becomes
    /// `<subject>@<domain>`, or stays as it is stored when it already contains `@`.
    #[serde(
        default,
        alias = "qualified-nameid",
        alias = "qualified-subject",
        alias = "door-subject-domain"
    )]
    nameid_domain: Option<String>,
    /// **An `https://` issuer on a `nameid-domain` door**, for a development machine where the
    /// server's `<base-url>` is `http://` and the party accepts only an `https://` issuer.
    ///
    /// When `true`, the door's `<saml-idp-service>` gets
    /// `<issuer-override>https://<host>/saml/sso/<domain>/metadata</issuer-override>`, with the
    /// host of `<base-url>`. Curity uses it for the metadata's `entityID` and the assertion's
    /// `<saml:Issuer>`; `<base-url>` and the OAuth addresses stay as they are.
    ///
    /// Refused without `nameid-domain`, and when parties sharing a door disagree on it.
    #[serde(default)]
    https_issuer: bool,
}

/// **A scope that a module's own grades need**, such as `staff`. A grade is a `roles` value on the
/// account *and* a scope of the same name on the token, and the scope has to exist at the token
/// service before a client may ask for it. The module that checks for the grade declares it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Scope {
    id: String,
    #[serde(default)]
    description: Option<String>,
}

/// **An origin the authentication service may send a browser back to**, and whether it is
/// where a logout lands when nothing else says. The whitelist is a set, so every page may
/// add to it; the default logout target is one value, so at most one contributor claims it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct AuthenticationRedirect {
    origin: String,
    #[serde(default)]
    default_logout: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct OauthClient {
    id: String,
    authentication: Authentication,
    #[serde(default, alias = "public-key")]
    public_key_jwk: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    proof_key: Option<ProofKey>,
    access_token_ttl: Option<u64>,
    refresh_token_ttl: Option<u64>,
    audience: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    capabilities: Vec<Capability>,
    sign_in: Option<ClientSignIn>,
    /// The `id` of a contributed `upstream-oidc` authenticator this client hands sign-in off to
    /// (alias for `sign-in = "<id>"`).
    upstream_oidc: Option<String>,
    /// **The claims mapper this client's tokens take instead of the server's default.** A claim
    /// reaches one audience's tokens and no other's when the client names a mapper that places it.
    /// The only one this renderer provides is `sign-access`, the default plus `name` in the access
    /// token (see `sign_access_mapper`), for a client whose api records who did something. Other
    /// clients' access tokens stay without the name (RFC 9068, data minimisation). `default` names
    /// the server's own, and any other name is refused, since Curity doesn't start with a reference
    /// to a mapper that doesn't exist.
    claims_mapper: Option<String>,
}

/// **How a person signs in through an OAuth client**: one of the provider's own forms (`password`
/// or `password-and-authenticator-app`), or the `id` of a contributed `upstream-oidc` authenticator
/// that this server hands the sign-in to. Any other name is refused in `check`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum ClientSignIn {
    Local(SignIn),
    Upstream(String),
}

/// **How a person signs in through a local form.** One choice per client and not an authenticator's
/// id: a contributor says what the login demands, and the provider keeps the names of what
/// implements it.
///
/// **Ordered weakest first**, which is what lets a server's `sign-in-floor` compare them.
#[derive(Debug, Default, Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
enum SignIn {
    /// The password form alone.
    #[default]
    Password,
    /// The password form, then an authenticator app, registered at the first sign-in and required
    /// ever after.
    PasswordAndAuthenticatorApp,
}

impl SignIn {
    /// What a login declaring `declared` demands on a server whose floor is `floor`: its own
    /// choice where it made one, the floor where it made none, the password alone where
    /// neither says. A declared choice below the floor is `check`'s to refuse.
    fn effective(declared: Option<SignIn>, floor: Option<SignIn>) -> SignIn {
        declared.or(floor).unwrap_or_default()
    }

    fn name(self) -> &'static str {
        match self {
            SignIn::Password => "password",
            SignIn::PasswordAndAuthenticatorApp => "password-and-authenticator-app",
        }
    }

    /// The authenticator `config.xml` names for the choice.
    fn authenticator(&self) -> &'static str {
        match self {
            SignIn::Password => "default-authenticator",
            SignIn::PasswordAndAuthenticatorApp => "html-mfa",
        }
    }
}

/// **How the client proves itself, one field rather than two flags**, so a client cannot
/// be both confidential and public.
///
/// `secret` carries no material. The key is the provider's own, held in its `clients`
/// credential bundle under the client's id and substituted in the pod, because a
/// contribution carries no secrets at all.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Authentication {
    Secret,
    PublicKey,
    None,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct ProofKey {
    required: bool,
    #[serde(default)]
    disallowed_methods: Vec<String>,
}

/// The flows a client may use. Closed, so a misspelling is refused here rather than by
/// curity at boot.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Capability {
    Code,
    ClientCredentials,
    Introspection,
}

impl Capability {
    fn element(&self) -> &'static str {
        match self {
            Capability::Code => "code",
            Capability::ClientCredentials => "client-credentials",
            Capability::Introspection => "introspection",
        }
    }
}

/// **An upstream OpenID Provider this server hands sign-in to.** Curity's own OIDC authenticator
/// (`authenticator-oidc.yang`): the person is redirected to the provider, comes back with its
/// id_token, and this server's subject is the provider's `sub`.
///
/// **The subject is carried through unchanged.** This authenticator isn't a password form, so
/// `subject-to-stored-username` and `subject-to-account-id`, which are added to password forms
/// only, never touch it. A client of this server reads as `sub` the exact string the provider sent.
/// There is no local account for such a person.
///
/// **The client secret carries no material.** The key is this component's own, held in the
/// `upstream` mount under the authenticator's id and put in inside the pod, because a contribution
/// carries no secrets. The `clients` mount works the same
/// way.
///
/// **The secret signs a client assertion; it is never sent.** A provider made from this module
/// registers a client with a secret as `symmetric-key`, which takes `client_secret_jwt` signed
/// HS512 and nothing else. Curity's authenticator signs with a symmetric signing key, whose
/// keystore is a data URL it parses (`jwk+json`, `p12`, `pem`, `bcfks`), and none of those takes
/// the shared secret as it is. So the `upstream` key holds the secret's keystore form, which
/// `operations/upstream-keystore` makes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct UpstreamOidc {
    /// The authenticator id, and so the callback is `<base>/<id>/callback`. Checked `[a-z0-9-]`,
    /// which also makes it safe inside the secret reference.
    id: String,
    /// The provider's discovery document, which Curity requires to end
    /// `/.well-known/openid-configuration`.
    configuration_url: String,
    /// The client id registered at the provider. Not a secret.
    client_id: String,
    /// **How many characters the shared secret has.** Curity checks a symmetric signing key's
    /// `size` against the key at load and has no default that fits, and the renderer never sees
    /// the secret, so the contribution says. The provider takes the secret's UTF-8 bytes as the
    /// HMAC key, and a secret is ASCII, so the size is eight bits a character. A wrong count is
    /// refused at boot (`Key size is not correct`), not at the first sign-in.
    client_secret_length: u16,
    /// The scopes requested of the provider. `openid` is required by the protocol; an empty list
    /// renders `openid` alone.
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct TokenHandler {
    id: String,
    spa_base_url: String,
    internal_client: String,
    proxy_keystore: String,
    proxy_type: String,
}

/// **A site's session-cookie key, named by the site and held here.** The pair is this component's
/// own, in its per-site `cookies` bundle — minted by the platform where it is absent — and the
/// gateway reads the private half through its link; so a contribution names only which site's key
/// the keystore is, and carries no material.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct EncryptionKey {
    id: String,
    curve: String,
    site: String,
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<String, String> {
    let mut base = None;
    let mut contributions = None;
    let mut file = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--base" => base = it.next(),
            "--contributions" => contributions = it.next(),
            // **Which of the files this renders**;
            // `config.xml` when absent.
            "--file" => file = it.next(),
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }
    let base = base.ok_or("`--base` is required")?;
    let contributions = contributions.ok_or("`--contributions` is required")?;
    let base = std::fs::read_to_string(&base).map_err(|e| format!("{base}: {e}"))?;
    let text =
        std::fs::read_to_string(&contributions).map_err(|e| format!("{contributions}: {e}"))?;
    let parsed: BTreeMap<String, Contribution> =
        toml::from_str(&text).map_err(|e| format!("the contributions do not parse: {e}"))?;
    match file.as_deref() {
        None | Some("config.xml") => render(&base, &parsed),
        Some("create-account.messages") => shown(
            &messages(&base, &parsed)?,
            "MAIL_CAUGHT",
            mail_caught(&parsed),
        ),
        // **The other pages that say a mail was sent.**
        Some(
            "forgot-password.messages" | "forgot-username.messages" | "account-activation.messages",
        ) => shown(&base, "MAIL_CAUGHT", mail_caught(&parsed)),
        // **The words of the messages the server mails.** All three take the same substitution;
        // what differs between them is their text, which is in the files.
        Some("email.messages" | "verify-account.messages" | "reset-password.messages") => {
            mail_worded(&base, &parsed)
        }
        // **The two enrolment pages where people stop.**
        Some("totp-register.messages") => {
            noted(&base, &parsed, "view.p1=", |n| n.authenticator.as_deref())
        }
        Some("recovery-codes.messages") => noted(&base, &parsed, "view.codes.description=", |n| {
            n.recovery_codes.as_deref()
        }),
        // **The two pages a username is typed on.**
        Some("authenticate.vm") => {
            let mails = parsed.values().any(|c| !c.email.is_empty());
            shown(&lowercased(&base, &parsed)?, "MAIL", mails)
        }
        Some("create-account.vm") => {
            let asks = parsed.values().any(|c| !c.terms.is_empty());
            let page = shown(&lowercased(&base, &parsed)?, "TERMS", asks)?;
            shown(&page, "NO_TERMS", !asks)
        }
        Some(other) => Err(format!(
            "this renderer makes `config.xml`, `create-account.messages`, `email.messages`, \
             `verify-account.messages`, `reset-password.messages`, `authenticate.vm`, \
             `create-account.vm`, `totp-register.messages`, `recovery-codes.messages`, \
             `forgot-password.messages`, `forgot-username.messages` and \
             `account-activation.messages`, not `{other}`"
        )),
    }
}

/// **Whether this server's mail is caught instead of delivered**, which the module says of each
/// plane (`mail-caught` in module.toml).
fn mail_caught(contributions: &BTreeMap<String, Contribution>) -> bool {
    contributions
        .values()
        .flat_map(|c| &c.mail_catcher)
        .any(|m| m.in_use == InUse::True)
}

/// **The registration page's words, with the terms of whoever contributes them.** The base's
/// `view.terms` line is replaced whole; one that no contributor fills keeps the base's own,
/// which names no company.
fn messages(base: &str, contributions: &BTreeMap<String, Contribution>) -> Result<String, String> {
    let base = &labelled(base, contributions)?;
    let claimants: Vec<(&str, &Vec<Term>)> = contributions
        .iter()
        .filter(|(_, c)| !c.terms.is_empty())
        .map(|(f, c)| (f.as_str(), &c.terms))
        .collect();
    let terms = match claimants.as_slice() {
        [] => return Ok(base.to_string()),
        [(_, terms)] => *terms,
        several => {
            return Err(format!(
                "a registration page asks for one agreement, and {} contribute terms: {}",
                several.len(),
                several
                    .iter()
                    .map(|(f, _)| *f)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    };
    let link = |t: &Term| format!("<a href=\"{}\" target=\"_blank\">{}</a>", t.url, t.title);
    let listed = match terms.as_slice() {
        [one] => link(one),
        [init @ .., last] => format!(
            "{} and {}",
            init.iter().map(link).collect::<Vec<_>>().join(", "),
            link(last)
        ),
        [] => unreachable!("a claimant has at least one term"),
    };
    let line = format!("view.terms=I agree to the {listed}.");
    let mut replaced = false;
    let out: Vec<String> = base
        .split('\n')
        .map(|l| {
            if l.starts_with("view.terms=") {
                replaced = true;
                line.clone()
            } else {
                l.to_string()
            }
        })
        .collect();
    if !replaced {
        return Err(
            "terms are contributed, and the messages base has no `view.terms=` line to put them in"
                .to_string(),
        );
    }
    Ok(out.join("\n"))
}

/// **The username field says what it asks for**, which depends on whether the username is the
/// address.
///
/// The base labels it `Email`, because with `username-is-email` the username *is* the address and
/// the page shows no separate email field. A system that contributes `username-is-email = false`
/// gets that field, and the page would then ask for "Email" twice.
///
/// Derived from the same setting and not contributed on its own, so the label can't disagree with
/// the field it names.
fn labelled(base: &str, contributions: &BTreeMap<String, Contribution>) -> Result<String, String> {
    let Some((from, reg)) = contributions
        .iter()
        .find_map(|(f, c)| c.registration.first().map(|r| (f.as_str(), r)))
    else {
        return Ok(base.to_string());
    };
    if reg.username_is_email {
        return Ok(base.to_string());
    }
    if !base.split('\n').any(|l| l.starts_with("view.username=")) {
        return Err(format!(
            "`{from}` says the username is not an address, but the messages base has no \
             `view.username=` line to relabel"
        ));
    }
    let out: Vec<&str> = base
        .split('\n')
        .map(|l| {
            let key = l.split_inclusive('=').next().unwrap_or(l);
            USERNAME_WORDS
                .iter()
                .copied()
                .find(|w| w.starts_with(key))
                .unwrap_or(l)
        })
        .collect();
    Ok(out.join("\n"))
}

/// What the lines that speak of the address say where the username is a name: the vendor's words.
const USERNAME_WORDS: [&str; 3] = [
    "view.username=Username",
    "error.validation.accountId.required=You have to enter a username",
    "error.validation.accountId.duplicate=The username you gave is already registered",
];

/// **The part of a page that only some servers show**: the lines between `##@IF_<part>@` and
/// `##@END_<part>@` stay or go, and the two markers always go.
///
/// A page shouldn't offer what its server can't do, such as terms nobody has published, or a mail
/// from a server that sends none.
fn shown(base: &str, part: &str, wanted: bool) -> Result<String, String> {
    let (open, close) = (format!("##@IF_{part}@"), format!("##@END_{part}@"));
    let at = |marker: &str| base.lines().position(|l| l.trim() == marker);
    let (Some(from), Some(to)) = (at(&open), at(&close)) else {
        return Err(format!(
            "the template has no `{open}` and `{close}` lines to render"
        ));
    };
    Ok(base
        .split('\n')
        .enumerate()
        .filter(|(i, _)| *i != from && *i != to && (wanted || !(from..to).contains(i)))
        .map(|(_, l)| l)
        .collect::<Vec<_>>()
        .join("\n"))
}

/// **The name this server calls itself in the messages it mails**, put in for `@BRAND@` wherever
/// the messages carry it.
///
/// **It is the `name` of a contributed `brand`**, which is also what an authenticator app shows for
/// this server's one-time codes, so the two can't disagree.
///
/// **A server nobody has named says `this service`**, and never the vendor's name: a mail that
/// names one company while its `From` is at another's domain is what a phishing filter is made to
/// catch.
const UNNAMED: &str = "this service";

fn mail_worded(
    base: &str,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let named: Vec<(&str, &str)> = contributions
        .iter()
        .filter_map(|(f, c)| {
            c.brand
                .first()
                .and_then(|b| b.name.as_deref())
                .map(|n| (f.as_str(), n))
        })
        .collect();
    // A second brand is refused where the brand itself is applied too. This file doesn't rely on
    // that.
    let name = match named.as_slice() {
        [] => UNNAMED,
        [(_, name)] => *name,
        several => {
            return Err(format!(
                "the messages a server mails name one sender, and {} contribute a brand name: {}",
                several.len(),
                several
                    .iter()
                    .map(|(f, _)| *f)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    };
    // **Refused and not passed through**, because `@BRAND@` would otherwise reach somebody's
    // mailbox.
    if !base.contains("@BRAND@") {
        return Err(
            "a mail message base carries no `@BRAND@` for the sending server's name".to_string(),
        );
    }
    Ok(base.replace("@BRAND@", name))
}

/// Each construct kind's parent, named by the closing tag it is spliced before.
const APPLICATIONS: &str = "</applications>";
const CLIENTS: &str = "</config-backed>";
const KEYS: &str = "</encryption-keys>";
/// Needed only where something contributes to it, since a base may carry no whitelist.
const REDIRECTS: &str = "</redirect-url-whitelist>";
/// The token service's scopes. A contributed scope lands after the base's
/// `default-scope-claim`s, which Curity loads regardless of sibling order.
const SCOPES: &str = "</scopes>";
/// The SAML IdP profile's parties.
const SERVICE_PROVIDERS: &str = "</service-providers>";

/// The server's `sign-in-floor`, if a system contributed one; `check` has refused two.
fn floor(contributions: &BTreeMap<String, Contribution>) -> Option<SignIn> {
    contributions
        .values()
        .find_map(|c| c.sign_in_floor.first())
        .map(|f| f.sign_in)
}

fn render(base: &str, contributions: &BTreeMap<String, Contribution>) -> Result<String, String> {
    check(base, contributions)?;
    let floor = floor(contributions);

    let lines: Vec<&str> = base.split('\n').collect();
    let mut at: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    // **A parent is required only where something is contributed into it.** A base with no
    // `</applications>` runs no token handler, and only a `token-handler` contribution makes that a
    // refusal.
    let needed = |tag: &str| {
        contributions.values().any(|c| match tag {
            APPLICATIONS => !c.token_handler.is_empty(),
            CLIENTS => !c.oauth_client.is_empty(),
            SCOPES => !c.scope.is_empty(),
            SERVICE_PROVIDERS => c
                .saml_service_provider
                .iter()
                .any(|sp| sp.confirmed_address.is_none() && sp.nameid_domain.is_none()),
            _ => !c.encryption_key.is_empty(),
        })
    };
    for tag in [APPLICATIONS, CLIENTS, KEYS, SCOPES, SERVICE_PROVIDERS] {
        let hits: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].trim() == tag)
            .collect();
        if hits.is_empty() && !needed(tag) {
            continue;
        }
        let [i] = hits[..] else {
            return Err(format!(
                "the base carries `{tag}` {} time(s), and a construct needs exactly one parent \
                 to go into",
                hits.len()
            ));
        };
        let indent = lines[i].len() - lines[i].trim_start().len();
        at.insert(tag, (i, indent + 2));
    }
    let redirects: Vec<(&String, &AuthenticationRedirect)> = contributions
        .iter()
        .flat_map(|(from, c)| c.authentication_redirect.iter().map(move |r| (from, r)))
        .collect();
    if !redirects.is_empty() {
        let hits: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].trim() == REDIRECTS)
            .collect();
        let [i] = hits[..] else {
            return Err(format!(
                "the base carries `{REDIRECTS}` {} time(s), and an authentication redirect \
                 needs exactly one whitelist to go into",
                hits.len()
            ));
        };
        let indent = lines[i].len() - lines[i].trim_start().len();
        at.insert(REDIRECTS, (i, indent + 2));
    }

    let mut blocks: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (from, c) in contributions {
        let (_, i) = at.get(APPLICATIONS).copied().unwrap_or_default();
        for h in &c.token_handler {
            blocks
                .entry(APPLICATIONS)
                .or_default()
                .extend(with_origin(from, i, handler(h, i)));
        }
        let (_, i) = at.get(CLIENTS).copied().unwrap_or_default();
        for cl in &c.oauth_client {
            blocks
                .entry(CLIENTS)
                .or_default()
                .extend(with_origin(from, i, client(cl, floor, i)));
        }
        let (_, i) = at.get(KEYS).copied().unwrap_or_default();
        for k in &c.encryption_key {
            blocks
                .entry(KEYS)
                .or_default()
                .extend(with_origin(from, i, key(k, i)));
        }
        let (_, i) = at.get(SCOPES).copied().unwrap_or_default();
        for sc in &c.scope {
            let mut b = vec![open(i, "scope"), leaf(i + 2, "id", &sc.id)];
            if let Some(d) = &sc.description {
                b.push(leaf(i + 2, "description", d));
            }
            for ac in contributions
                .values()
                .flat_map(|c| &c.account_claim)
                .filter(|ac| ac.scope == sc.id)
            {
                b.push(leaf(i + 2, "claims", &ac.name));
            }
            b.push(close(i, "scope"));
            blocks
                .entry(SCOPES)
                .or_default()
                .extend(with_origin(from, i, b));
        }
        let (_, i) = at.get(SERVICE_PROVIDERS).copied().unwrap_or_default();
        // A party with a door of its own goes into that door's profile instead.
        for sp in c
            .saml_service_provider
            .iter()
            .filter(|sp| sp.confirmed_address.is_none() && sp.nameid_domain.is_none())
        {
            blocks
                .entry(SERVICE_PROVIDERS)
                .or_default()
                .extend(with_origin(from, i, service_provider(sp, floor, i)));
        }
        if let Some((_, i)) = at.get(REDIRECTS).copied() {
            for r in &c.authentication_redirect {
                blocks.entry(REDIRECTS).or_default().extend(with_origin(
                    from,
                    i,
                    vec![
                        leaf(i, "url", &r.origin),
                        leaf(i, "url", &format!("{}/*", r.origin)),
                    ],
                ));
            }
        }
    }
    // **The default logout target lands after the whitelist**, at its indent, where the
    // authentication service's schema puts it.
    let logout = redirects
        .iter()
        .find(|(_, r)| r.default_logout)
        .map(|(from, r)| (*from, r.origin.clone()));

    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    for (n, line) in lines.iter().enumerate() {
        for (tag, (i, _)) in &at {
            if *i == n
                && let Some(b) = blocks.get(tag)
            {
                out.extend(b.iter().cloned());
            }
        }
        out.push((*line).to_string());
        if let (Some((from, origin)), Some((i, inner))) = (&logout, at.get(REDIRECTS))
            && *i == n
        {
            out.extend(with_origin(
                from,
                inner - 2,
                vec![leaf(inner - 2, "logout-redirect-url", origin)],
            ));
        }
    }
    let rendered = mailed(
        qualified(
            registered(branded(out.join("\n"), contributions)?, contributions)?,
            contributions,
        )?,
        contributions,
    )?;
    let rendered = upstream_authenticators(&rendered, contributions)?;
    let rendered = stored_username_subject(&rendered)?;
    let rendered = confirmed_address_doors(base, &rendered, contributions, floor)?;
    let rendered = nameid_domain_doors(base, &rendered, contributions, floor)?;
    let rendered = introspect_access_token_jwt(&rendered)?;
    let rendered = match floor {
        Some(least) if least > SignIn::Password => registration_behind(&rendered, least),
        _ => rendered,
    };
    let rendered = match contributions
        .iter()
        .find_map(|(f, c)| c.subject.first().map(|s| (f.as_str(), s.value)))
    {
        Some((from, SubjectValue::AccountId)) => account_id_subject(&rendered, from)?,
        _ => rendered,
    };
    let rendered = match contributions
        .iter()
        .find_map(|(f, c)| c.account_deletion.first().map(|d| (f.as_str(), d.allowed)))
    {
        Some((from, true)) => deletion_allowed(&rendered, from)?,
        _ => rendered,
    };
    let rendered = match contributions
        .iter()
        .find_map(|(f, c)| c.access_token.first().map(|a| (f.as_str(), a.format)))
    {
        Some((from, AccessTokenFormat::Jwt)) => access_tokens_as_jwt(&rendered, from)?,
        _ => rendered,
    };
    let rendered = account_claims(&rendered, contributions)?;
    let rendered = sign_access_mapper(&rendered, contributions)?;
    let rendered = only_what_is_asked_for(&rendered, contributions, floor);
    match contributions.iter().find_map(|(f, c)| {
        c.registration
            .first()
            .map(|r| (f.as_str(), r.self_registration))
    }) {
        Some((from, false)) => without_registration(&rendered, from),
        _ => Ok(rendered),
    }
}

/// The scope that Curity's account management API demands of every token.
const ACCOUNT_API_SCOPE: &str = "user_management_admin";

/// **Three parts of the base stay only where the system asks for them.** A Curity licence names the
/// features it covers, and Curity doesn't list any of these three for its free Community Edition. A
/// system that doesn't need them gets by with a smaller licence, and has less that can be attacked.
///
/// - The authenticator app (`html-mfa`, `require-mfa`, `totp1` and the throttler for recovery codes)
///   stays where a client, a SAML service or the server's `sign-in-floor` says
///   `password-and-authenticator-app`;
/// - the SAML identity provider stays where there is a `saml-service-provider`;
/// - the account management API stays where a client may ask for the scope `user_management_admin`.
///   Without such a client nobody can get a token that the API accepts.
///
/// This runs after every step that copies one of these parts or adds to it.
fn only_what_is_asked_for(
    rendered: &str,
    contributions: &BTreeMap<String, Contribution>,
    floor: Option<SignIn>,
) -> String {
    let app = SignIn::PasswordAndAuthenticatorApp;
    let clients: Vec<&OauthClient> = contributions
        .values()
        .flat_map(|c| &c.oauth_client)
        .collect();
    let services: Vec<&SamlServiceProvider> = contributions
        .values()
        .flat_map(|c| &c.saml_service_provider)
        .collect();
    let mut lines: Vec<String> = rendered.split('\n').map(str::to_string).collect();

    if floor != Some(app)
        && !clients
            .iter()
            .any(|c| c.sign_in == Some(ClientSignIn::Local(app)))
        && !services.iter().any(|s| s.sign_in == Some(app))
    {
        take_out(&mut lines, "authentication-action", "require-mfa");
        take_out(&mut lines, "authenticator", "html-mfa");
        take_out(&mut lines, "authenticator", "totp1");
        take_out(&mut lines, "throttler", "recovery-code");
    }
    if services.is_empty() {
        take_out(&mut lines, "profile", "saml-idp");
        lines.retain(|l| l.trim() != "<endpoints>saml-sso</endpoints>");
    }
    if !clients
        .iter()
        .any(|c| c.scopes.iter().any(|s| s == ACCOUNT_API_SCOPE))
    {
        take_out(&mut lines, "profile", "user-management");
        take_out(&mut lines, "authorization-manager", "group-authz");
        lines.retain(|l| l.trim() != "<endpoints>um-graphql</endpoints>");
    }
    lines.join("\n")
}

/// The `<tag>` block with this id, taken out together with the comment in front of it. No
/// contribution can have the same id, since `check` refuses the ones the base uses.
fn take_out(lines: &mut Vec<String>, tag: &str, id: &str) {
    let id = format!("<id>{id}</id>");
    let Some((mut start, end)) = lines
        .iter()
        .position(|l| l.trim() == id)
        .and_then(|at| block_around(lines, at, tag))
    else {
        return;
    };
    if start > 0
        && lines[start - 1].trim_end().ends_with("-->")
        && let Some(comment) = (0..start).rev().find(|&i| lines[i].contains("<!--"))
        && lines[comment].trim_start().starts_with("<!--")
    {
        start = comment;
    }
    lines.drain(start..=end);
}

/// Each account claim declared beside the base's claims, read from its attribute, and mapped
/// into the default mapper's access token and id token.
fn account_claims(
    rendered: &str,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let claims: Vec<(&str, &AccountClaim)> = contributions
        .iter()
        .flat_map(|(f, c)| c.account_claim.iter().map(move |ac| (f.as_str(), ac)))
        .collect();
    if claims.is_empty() {
        return Ok(rendered.to_string());
    }
    let lines: Vec<&str> = rendered.split('\n').collect();
    let at = |tag: &str| lines.iter().position(|l| l.trim() == tag);
    let (Some(provider), Some(access), Some(id)) = (
        at("<claims-value-provider>"),
        at("</access_token>"),
        at("</id_token>"),
    ) else {
        return Err("account claims are contributed, and the provider's configuration has no claims provider \
                    and default mapper to declare them in".to_string());
    };
    let indent = |n: usize| lines[n].len() - lines[n].trim_start().len();
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + claims.len() * 10);
    for (n, line) in lines.iter().enumerate() {
        if n == provider {
            let i = indent(n);
            for (from, ac) in &claims {
                out.extend(with_origin(
                    from,
                    i,
                    vec![
                        open(i, "claim"),
                        leaf(i + 2, "name", &ac.name),
                        leaf(
                            i + 2,
                            "value-provided-by",
                            "account-manager-claims-provider",
                        ),
                        open(i + 2, "transformation"),
                        leaf(
                            i + 4,
                            "input-attribute-names",
                            ac.attribute.as_deref().unwrap_or(&ac.name),
                        ),
                        close(i + 2, "transformation"),
                        close(i, "claim"),
                    ],
                ));
            }
        }
        if n == access || n == id {
            let i = indent(n) + 2;
            for (_, ac) in &claims {
                out.push(leaf(i, "claim", &ac.name));
            }
        }
        out.push((*line).to_string());
    }
    Ok(out.join("\n"))
}

/// The one claims-mapper this renderer derives: the default, with `name` in the access token.
const SIGN_ACCESS: &str = "sign-access";

/// **`sign-access`: the default claims mapper with `name` added to the access token.** The default
/// mapper keeps `name` to the id token and userinfo. A client that names `sign-access` carries it
/// in the access token too, so its api can read who signed in off the token it introspects, while
/// no other audience's access token gains it (RFC 9068, data minimisation).
///
/// **Derived from the default when the file is rendered, never written by hand**, so the two can't
/// drift apart: whatever the default's access token carries, including any `account_claim` already
/// put into it, this carries the same, plus `name`. The id token and userinfo are the default's.
///
/// Runs only where a contributed client names it. The mapper goes into `<claims-mappers>` after the
/// default and before `<default-claims-mapper>`, which stays as it was.
fn sign_access_mapper(
    rendered: &str,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let wanted = contributions
        .values()
        .flat_map(|c| &c.oauth_client)
        .any(|cl| cl.claims_mapper.as_deref() == Some(SIGN_ACCESS));
    if !wanted {
        return Ok(rendered.to_string());
    }
    let lines: Vec<&str> = rendered.split('\n').collect();
    // Scoped to `<claims-mappers>`, since `<id>default</id>` also names a service role elsewhere.
    let mappers_at = lines
        .iter()
        .position(|l| l.trim() == "<claims-mappers>")
        .ok_or(
            "a client names `sign-access`, and the provider's configuration has no \
             `<claims-mappers>` to derive it in",
        )?;
    let id_at = (mappers_at..lines.len())
        .find(|&i| lines[i].trim() == "<id>default</id>")
        .ok_or(
            "a client names `sign-access`, and the provider's configuration has no `default` \
             claims-mapper to derive it from",
        )?;
    let open_at = (mappers_at..=id_at)
        .rev()
        .find(|&i| lines[i].trim() == "<claims-mapper>")
        .ok_or("the `default` claims-mapper has no opening tag")?;
    let close_at = (id_at..lines.len())
        .find(|&i| lines[i].trim() == "</claims-mapper>")
        .ok_or("the `default` claims-mapper is not closed")?;

    // Clone the default block, renaming its id.
    let mut block: Vec<String> = (open_at..=close_at)
        .map(|i| {
            if lines[i].trim() == "<id>default</id>" {
                let ind = lines[i].len() - lines[i].trim_start().len();
                leaf(ind, "id", SIGN_ACCESS)
            } else {
                lines[i].to_string()
            }
        })
        .collect();

    // Add `name` to the clone's access token, in sorted order among its claims, unless it is
    // already there.
    let acc_open = block
        .iter()
        .position(|l| l.trim() == "<access_token>")
        .ok_or("the `default` claims-mapper has no access token section")?;
    let acc_close = (acc_open..block.len())
        .find(|&i| block[i].trim() == "</access_token>")
        .ok_or("the `default` claims-mapper's access token section is not closed")?;
    if !block[acc_open..=acc_close]
        .iter()
        .any(|l| l.trim() == "<claim>name</claim>")
    {
        let claim_indent = (block[acc_open].len() - block[acc_open].trim_start().len()) + 2;
        let insert_at = (acc_open + 1..=acc_close)
            .find(|&i| {
                let t = block[i].trim();
                t == "</access_token>"
                    || t.strip_prefix("<claim>")
                        .and_then(|s| s.strip_suffix("</claim>"))
                        .is_some_and(|c| c > "name")
            })
            .unwrap_or(acc_close);
        block.insert(insert_at, leaf(claim_indent, "claim", "name"));
    }

    let mapper_indent = lines[open_at].len() - lines[open_at].trim_start().len();
    let comment = format!(
        "{}<!-- `{SIGN_ACCESS}` = the `default` mapper plus `name` in the access token, derived \
         by the renderer -->",
        " ".repeat(mapper_indent)
    );
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + block.len() + 1);
    for (n, line) in lines.iter().enumerate() {
        out.push((*line).to_string());
        if n == close_at {
            out.push(comment.clone());
            out.extend(block.iter().cloned());
        }
    }
    Ok(out.join("\n"))
}

/// The account manager's `enable-registration` taken out, so nobody can sign up.
fn without_registration(rendered: &str, from: &str) -> Result<String, String> {
    let start = rendered.find("<enable-registration>").ok_or_else(|| {
        format!("`{from}` turns self-registration off, and the provider's configuration has no `enable-registration`")
    })?;
    let end = rendered[start..]
        .find("</enable-registration>")
        .ok_or_else(|| format!("`{from}`: the provider's `enable-registration` is not closed"))?
        + start
        + "</enable-registration>".len();
    let line_start = rendered[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = rendered[end..]
        .find('\n')
        .map(|i| i + end)
        .unwrap_or(rendered.len());
    Ok(format!(
        "{}{}",
        &rendered[..line_start],
        &rendered[(line_end + 1).min(rendered.len())..]
    ))
}

/// `<access-token-as-jwt/>` into the token service's default issuer, after its JWT settings,
/// which the product requires beside it.
fn access_tokens_as_jwt(rendered: &str, from: &str) -> Result<String, String> {
    let lines: Vec<&str> = rendered.split('\n').collect();
    let service = lines
        .iter()
        .position(|l| l.trim() == "<id>token-service</id>")
        .ok_or_else(|| format!("`{from}` asks for JWT access tokens, and the provider's configuration has no token-service profile"))?;
    let end = (service..lines.len())
        .find(|&i| lines[i].trim() == "</profile>")
        .unwrap_or(lines.len());
    if lines[service..end]
        .iter()
        .any(|l| l.trim().starts_with("<assisted-token>") || l.trim() == "<assisted-token/>")
    {
        return Err(format!(
            "`{from}` asks for JWT access tokens, and the token service allows the assisted-token flow, whose tokens must be opaque"
        ));
    }
    let settings = (service..end)
        .find(|&i| lines[i].trim() == "</jwt-issuer-settings>")
        .filter(|&i| lines[..i].iter().rposition(|l| l.trim() == "<default-token-issuer>").is_some_and(|d| d > service))
        .ok_or_else(|| format!("`{from}` asks for JWT access tokens, and the token service's default issuer has no `jwt-issuer-settings` to sign them"))?;
    let i = lines[settings].len() - lines[settings].trim_start().len();
    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    out.splice(
        settings + 1..settings + 1,
        with_origin(
            from,
            i,
            vec![format!("{}<access-token-as-jwt/>", " ".repeat(i))],
        ),
    );
    Ok(out.join("\n"))
}

/// A `delete-account` rule on `account` into the admin rule-list, for a system that asked for it.
fn deletion_allowed(rendered: &str, from: &str) -> Result<String, String> {
    let lines: Vec<&str> = rendered.split('\n').collect();
    // The rule-list, not the claim of the same name: found after the authorization manager's id.
    let list = lines
        .iter()
        .position(|l| l.trim() == "<id>group-authz</id>")
        .and_then(|m| (m..lines.len()).find(|&i| lines[i].trim() == "<name>admin</name>"))
        .ok_or_else(|| format!("`{from}` allows account deletion, and the provider's configuration has no admin rule-list under group-authz"))?;
    let end = (list..lines.len())
        .find(|&i| lines[i].trim() == "</rule-list>")
        .ok_or_else(|| format!("`{from}`: the admin rule-list is not closed"))?;
    let after_rule = (list..end)
        .rfind(|&i| lines[i].trim() == "</rule>")
        .ok_or_else(|| format!("`{from}`: the admin rule-list has no rules"))?;
    let pad = " ".repeat(lines[after_rule].len() - lines[after_rule].trim_start().len());
    let mut out: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
    out.splice(
        after_rule + 1..after_rule + 1,
        with_origin(
            from,
            pad.len(),
            vec![
                format!("{pad}<rule>"),
                format!("{pad}  <name>delete-account</name>"),
                format!("{pad}  <access-operation>delete</access-operation>"),
                format!("{pad}  <attribute>account</attribute>"),
                format!("{pad}  <decision>allow</decision>"),
                format!("{pad}</rule>"),
            ],
        ),
    );
    Ok(out.join("\n"))
}

const USERNAME_LOOKUP: &str = "username-lookup";
/// **Each contributed upstream OpenID Provider, declared as an authenticator**, just before
/// `</authenticators>`, beside the base's own forms. A server without one gets nothing here and
/// needs no `upstream` secret.
///
/// It runs before the steps that change the subject on purpose. They look for password forms and
/// skip this authenticator, which carries the provider's `sub` through unchanged.
///
/// Each one's secret is declared as a signing key too, before `</signing-keys>`, which is what its
/// client assertion is signed with.
fn upstream_authenticators(
    rendered: &str,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let upstream: Vec<(&String, &UpstreamOidc)> = contributions
        .iter()
        .flat_map(|(from, c)| c.upstream_oidc.iter().map(move |u| (from, u)))
        .collect();
    if upstream.is_empty() {
        return Ok(rendered.to_string());
    }
    let lines: Vec<&str> = rendered.split('\n').collect();
    let close_at = lines
        .iter()
        .position(|l| l.trim() == "</authenticators>")
        .ok_or(
            "a system hands sign-in off to an upstream provider, but the base has no \
             `<authenticators>` to declare the authenticator in",
        )?;
    let keys_at = lines
        .iter()
        .position(|l| l.trim() == "</signing-keys>")
        .ok_or(
            "a system hands sign-in off to an upstream provider, but the base has no \
             `<signing-keys>` to declare its secret in",
        )?;
    let indent = lines[close_at].len() - lines[close_at].trim_start().len();
    let keys_indent = lines[keys_at].len() - lines[keys_at].trim_start().len();
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + upstream.len() * 16);
    for (n, line) in lines.iter().enumerate() {
        if n == close_at {
            for (from, u) in &upstream {
                out.extend(with_origin(
                    from,
                    indent + 2,
                    upstream_authenticator(u, indent + 2),
                ));
            }
        }
        if n == keys_at {
            for (from, u) in &upstream {
                out.extend(with_origin(
                    from,
                    keys_indent + 2,
                    upstream_signing_key(u, keys_indent + 2),
                ));
            }
        }
        out.push((*line).to_string());
    }
    Ok(out.join("\n"))
}

const STORED_USERNAME: &str = "subject-to-stored-username";
const STORED_USERNAME_SCRIPT: &str = include_str!("stored-username.js");
const POST_RESET_ASSESS: &str = "post-reset-confirm-assess";
const POST_RESET_RECORD: &str = "post-reset-confirm-record";
const POST_RESET_LOOKUP: &str = "post-reset-confirm-lookup";
const POST_RESET_SCRIPT: &str = include_str!("post-reset-confirm.js");

/// **Every password form signs in as the username the account stores**, and **an account that was
/// never confirmed is confirmed by a password reset, while a deactivated or erased one is
/// refused**.
///
/// Five actions are declared beside `require-mfa` and run first in each password form's login,
/// before `require-mfa`:
///
/// - `username-lookup` looks the account up by the typed username, into `subject-attributes`;
/// - `subject-to-stored-username` sets the subject to `account.userName`, so the second factor,
///   `sub`, the SAML NameID and an account-id swap after them all start from the stored form;
/// - `post-reset-confirm-assess` looks at the account. After a password reset Curity signs the
///   person in without checking that the account is active. If it isn't active, not erased, and its
///   address was never confirmed, this prepares `unconfirmedEmails` and `unconfirmedActive`. If its
///   address was confirmed before, somebody deactivated it, and the sign-in stops;
/// - `post-reset-confirm-record` writes those two to the account when they are there, and does
///   nothing for an account that already is active;
/// - `post-reset-confirm-lookup` reads the account again, so `require-mfa` and the tokens see it as
///   it now is.
///
/// A base with no password form is left as it is.
fn stored_username_subject(rendered: &str) -> Result<String, String> {
    let lines: Vec<&str> = rendered.split('\n').collect();
    if !lines.iter().any(|l| l.trim().starts_with("<html-form ")) {
        return Ok(rendered.to_string());
    }
    // Into the base's own action list, or a new one before `<authenticators>`.
    let (declare_at, new_list) = match lines.iter().position(|l| l.trim() == "<authentication-action>") {
        Some(first) => (
            (first..lines.len())
                .find(|&i| lines[i].trim() == "</authentication-actions>")
                .ok_or("the base's authentication action list is not closed")?,
            false,
        ),
        None => (
            lines
                .iter()
                .position(|l| l.trim() == "<authenticators>")
                .ok_or("the base has password forms and no `<authenticators>` to declare the subject's actions beside")?,
            true,
        ),
    };

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 90);
    let mut in_authenticator = false;
    let mut password_form = false;
    let mut chained = false;
    let chain = [
        USERNAME_LOOKUP,
        STORED_USERNAME,
        POST_RESET_ASSESS,
        POST_RESET_RECORD,
        POST_RESET_LOOKUP,
    ];
    for (n, line) in lines.iter().enumerate() {
        let t = line.trim();
        let indent = line.len() - line.trim_start().len();

        if n == declare_at {
            let i = indent + 2;
            if new_list {
                out.push(open(indent, "authentication-actions"));
            }
            out.extend([
                open(i, "authentication-action"),
                leaf(i + 2, "id", USERNAME_LOOKUP),
                format!("{}<lookup-account xmlns=\"https://curity.se/ns/ext-conf/lookup-account\">", " ".repeat(i + 2)),
                open(i + 4, "account-manager"),
                leaf(i + 6, "id", "default-account-manager"),
                close(i + 4, "account-manager"),
                leaf(i + 4, "lookup-method", "by-username"),
                leaf(i + 4, "attribute-location", "subject-attributes"),
                close(i + 2, "lookup-account"),
                close(i, "authentication-action"),
                open(i, "authentication-action"),
                leaf(i + 2, "id", STORED_USERNAME),
                format!("{}<script-transformer xmlns=\"https://curity.se/ns/ext-conf/script-transformer\">", " ".repeat(i + 2)),
                leaf(i + 4, "attributes-location", "subject-attributes"),
                leaf(i + 4, "transformation-procedure", STORED_USERNAME),
                close(i + 2, "script-transformer"),
                close(i, "authentication-action"),
                open(i, "authentication-action"),
                leaf(i + 2, "id", POST_RESET_ASSESS),
                format!("{}<script-transformer xmlns=\"https://curity.se/ns/ext-conf/script-transformer\">", " ".repeat(i + 2)),
                leaf(i + 4, "attributes-location", "subject-attributes"),
                leaf(i + 4, "transformation-procedure", POST_RESET_ASSESS),
                close(i + 2, "script-transformer"),
                close(i, "authentication-action"),
                open(i, "authentication-action"),
                leaf(i + 2, "id", POST_RESET_RECORD),
                format!("{}<update-account xmlns=\"https://curity.se/ns/ext-conf/update-account\">", " ".repeat(i + 2)),
                open(i + 4, "account-manager"),
                leaf(i + 6, "id", "default-account-manager"),
                close(i + 4, "account-manager"),
                open(i + 4, "operation"),
                leaf(i + 6, "name", "confirm-unconfirmed-email"),
                open(i + 6, "replace-attribute"),
                leaf(i + 8, "source-attribute-is-required", "false"),
                leaf(i + 8, "source-attribute-location", "subject-attributes"),
                leaf(i + 8, "source-attribute-path", "unconfirmedEmails"),
                leaf(i + 8, "target-attribute-path", "emails"),
                close(i + 6, "replace-attribute"),
                close(i + 4, "operation"),
                open(i + 4, "operation"),
                leaf(i + 6, "name", "activate-unconfirmed-account"),
                open(i + 6, "replace-attribute"),
                leaf(i + 8, "source-attribute-is-required", "false"),
                leaf(i + 8, "source-attribute-location", "subject-attributes"),
                leaf(i + 8, "source-attribute-path", "unconfirmedActive"),
                leaf(i + 8, "target-attribute-path", "active"),
                close(i + 6, "replace-attribute"),
                close(i + 4, "operation"),
                close(i + 2, "update-account"),
                close(i, "authentication-action"),
                open(i, "authentication-action"),
                leaf(i + 2, "id", POST_RESET_LOOKUP),
                format!("{}<lookup-account xmlns=\"https://curity.se/ns/ext-conf/lookup-account\">", " ".repeat(i + 2)),
                open(i + 4, "account-manager"),
                leaf(i + 6, "id", "default-account-manager"),
                close(i + 4, "account-manager"),
                leaf(i + 4, "lookup-method", "by-username"),
                leaf(i + 4, "attribute-location", "subject-attributes"),
                close(i + 2, "lookup-account"),
                close(i, "authentication-action"),
            ]);
            if new_list {
                out.push(close(indent, "authentication-actions"));
            }
        }

        if t == "<authenticator>" {
            in_authenticator = true;
            password_form = false;
            chained = false;
        } else if in_authenticator && t.starts_with("<html-form ") {
            password_form = true;
        } else if in_authenticator && password_form && t == "<authentication-actions>" && !chained {
            // First in the chain: pushed after the list's opening tag.
            out.push((*line).to_string());
            for action in chain {
                out.push(leaf(indent + 2, "login", action));
            }
            chained = true;
            continue;
        } else if t == "</authenticator>" {
            if password_form && !chained {
                let i = indent + 2;
                out.push(open(i, "authentication-actions"));
                for action in chain {
                    out.push(leaf(i + 2, "login", action));
                }
                out.push(close(i, "authentication-actions"));
            }
            in_authenticator = false;
        }
        out.push((*line).to_string());
    }
    let with_stored = with_procedure(
        &out.join("\n"),
        "the base",
        "transformation-procedure",
        STORED_USERNAME,
        STORED_USERNAME_SCRIPT,
    )?;
    with_procedure(
        &with_stored,
        "the base",
        "transformation-procedure",
        POST_RESET_ASSESS,
        POST_RESET_SCRIPT,
    )
}

const ADDRESS_CODE: &str = "address-code";
const ADDRESS_REFUSE: &str = "confirmed-address-refuse";
const ADDRESS_SEND: &str = "confirmed-address-code";
const ADDRESS_RECORD: &str = "confirmed-address-record";
const ADDRESS_LOOKUP: &str = "confirmed-address-lookup";
const ADDRESS_SUBJECT: &str = "confirmed-address-subject";
const ADDRESS_ASSESS_SCRIPT: &str = include_str!("confirmed-address-assess.js");
const ADDRESS_SUBJECT_SCRIPT: &str = include_str!("confirmed-address-subject.js");
/// The account attribute a confirmation is kept in: the address itself, lowercased.
const CONFIRMED_ADDRESS: &str = "confirmedAddress";

/// A door's name in ids: its domain with the dots made dashes (`acme-example`).
fn door_slug(domain: &str) -> String {
    domain.replace('.', "-")
}

/// The `<tag>` block around line `at`: from the `<tag>` line before it to the first `</tag>`
/// after it at the same indent, as inclusive line indices.
fn block_around(lines: &[String], at: usize, tag: &str) -> Option<(usize, usize)> {
    let (o, c) = (format!("<{tag}>"), format!("</{tag}>"));
    let start = (0..=at).rev().find(|&i| lines[i].trim() == o)?;
    let indent = lines[start].len() - lines[start].trim_start().len();
    let end = (start..lines.len()).find(|&i| {
        lines[i].trim() == c && lines[i].len() - lines[i].trim_start().len() == indent
    })?;
    Some((start, end))
}

/// Text without its XML comments, keeping only the lines that hold something else.
fn uncommented(text: &str) -> Vec<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(o) = rest.find("<!--") {
        out.push_str(&rest[..o]);
        rest = match rest[o..].find("-->") {
            Some(c) => &rest[o + c + 3..],
            None => "",
        };
    }
    out.push_str(rest);
    out.split('\n')
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// Lines moved to indent `to`, keeping their indent relative to the first.
fn reindented(block: Vec<String>, to: usize) -> Vec<String> {
    let have = block
        .first()
        .map(|l| l.len() - l.trim_start().len())
        .unwrap_or(0);
    block
        .into_iter()
        .map(|l| {
            let own = l.len() - l.trim_start().len();
            format!(
                "{}{}",
                " ".repeat(to + own.saturating_sub(have)),
                l.trim_start()
            )
        })
        .collect()
}

/// **A confirmed-address door for each domain a SAML party names in `confirmed-address`**:
///
/// - a second SAML profile, a copy of the base's without its comments, at `/saml/sso/<domain>`,
///   whose issuer Curity makes that endpoint's metadata URL, served by the same service role as
///   `saml-sso`;
/// - its parties, pinned to `html-mfa-<slug>`: a copy of the rendered `html-mfa` (password form,
///   the stored username, `require-mfa`) with six actions after it;
/// - `confirmed-address-assess-<slug>`, a script that decides the address (its header says how),
///   `confirmed-address-refuse` (deny), `confirmed-address-code` (a multi-factor condition that
///   runs `address-code`, the product's email authenticator, which mails a six-digit code to the
///   account's own address and is never satisfied by an earlier session),
///   `confirmed-address-record` (writes the address into `confirmedAddress`),
///   `confirmed-address-lookup` (reads the account again) and `confirmed-address-subject`, which
///   makes the stored confirmation the subject or fails the sign-in.
///
/// The base's own profile, its `html-mfa` and their parties are left exactly as they were.
fn confirmed_address_doors(
    base: &str,
    rendered: &str,
    contributions: &BTreeMap<String, Contribution>,
    floor: Option<SignIn>,
) -> Result<String, String> {
    let mut doors: BTreeMap<&str, Vec<(&String, &SamlServiceProvider)>> = BTreeMap::new();
    for (from, c) in contributions {
        for sp in &c.saml_service_provider {
            if let Some(d) = &sp.confirmed_address {
                doors.entry(d.as_str()).or_default().push((from, sp));
            }
        }
    }
    let Some(who) = doors.values().next().map(|p| p[0].0.as_str()) else {
        return Ok(rendered.to_string());
    };
    let mut lines: Vec<String> = rendered.split('\n').map(str::to_string).collect();
    let find = |lines: &[String], t: &str| lines.iter().position(|l| l.trim() == t);

    // What a door is built from, each refused by name where it is missing.
    let base_profile = {
        let b: Vec<String> = base.split('\n').map(str::to_string).collect();
        let at = find(&b, "<id>saml-idp</id>").ok_or_else(|| {
            format!("`{who}` asks for a confirmed-address door, and the provider's configuration has no SAML IdP profile `saml-idp` to copy")
        })?;
        let (s, e) =
            block_around(&b, at, "profile").ok_or("the base's SAML IdP profile is not closed")?;
        uncommented(&b[s..=e].join("\n"))
    };
    if !lines
        .iter()
        .any(|l| l.trim() == format!("<email-provider>{EMAIL_PROVIDER}</email-provider>"))
    {
        return Err(format!(
            "`{who}` asks for a confirmed-address door, which mails a code to the account's address, \
             and this server sends no mail: contribute `email` with a sender"
        ));
    }
    let mfa_id = SignIn::PasswordAndAuthenticatorApp.authenticator();
    let mfa_at = find(&lines, &format!("<id>{mfa_id}</id>")).ok_or_else(|| {
        format!("`{who}` asks for a confirmed-address door, and the provider's configuration has no `{mfa_id}` to build its login from")
    })?;
    let (ms, me) =
        block_around(&lines, mfa_at, "authenticator").ok_or("`html-mfa` is not closed")?;
    let mfa: Vec<String> = lines[ms..=me].to_vec();
    let indent_of = |l: &String| l.len() - l.trim_start().len();
    let profiles_close =
        find(&lines, "</profiles>").ok_or("the configuration has no `</profiles>`")?;
    let pi = indent_of(&lines[profiles_close]) + 2;
    let auth_close =
        find(&lines, "</authenticators>").ok_or("the configuration has no `</authenticators>`")?;
    let ai = indent_of(&lines[auth_close]) + 2;
    let first_action = find(&lines, "<authentication-action>")
        .ok_or("the configuration has no authentication actions")?;
    let actions_close = (first_action..lines.len())
        .find(|&i| lines[i].trim() == "</authentication-actions>")
        .ok_or("the base's authentication action list is not closed")?;
    let xi = indent_of(&lines[actions_close]) + 2;
    let role_at = find(&lines, "<endpoints>saml-sso</endpoints>").ok_or_else(|| {
        format!("`{who}` asks for a confirmed-address door, and no service role serves `saml-sso` to serve it beside")
    })?;
    let ri = indent_of(&lines[role_at]);

    let mut new_profiles: Vec<String> = Vec::new();
    let mut new_authenticators: Vec<String> = Vec::new();
    let mut new_actions: Vec<String> = Vec::new();
    let mut new_endpoints: Vec<String> = Vec::new();
    let mut assess: Vec<(String, String)> = Vec::new();

    for (domain, parties) in &doors {
        let slug = door_slug(domain);
        let authenticator = format!("{mfa_id}-{slug}");
        let assess_id = format!("confirmed-address-assess-{slug}");

        // The profile: the base's, renamed, at its own endpoint, answering these parties.
        let mut profile: Vec<String> = Vec::new();
        for l in &base_profile {
            let t = l.trim();
            let pad = " ".repeat(indent_of(l));
            match t {
                "<id>saml-idp</id>" => profile.push(format!("{pad}<id>saml-idp-{slug}</id>")),
                "<id>saml-sso</id>" => profile.push(format!("{pad}<id>saml-sso-{slug}</id>")),
                "<uri>/saml/sso</uri>" => {
                    profile.push(format!("{pad}<uri>/saml/sso/{domain}</uri>"))
                }
                "</service-providers>" => {
                    let i = pad.len() + 2;
                    let pinned =
                        format!("<allowed-authenticators>{mfa_id}</allowed-authenticators>");
                    let door =
                        format!("<allowed-authenticators>{authenticator}</allowed-authenticators>");
                    for (from, sp) in parties {
                        let b = service_provider(sp, floor, i)
                            .into_iter()
                            .map(|x| x.replace(&pinned, &door))
                            .collect();
                        profile.extend(with_origin(from, i, b));
                    }
                    profile.push(l.clone());
                }
                _ => profile.push(l.clone()),
            }
        }
        new_profiles.extend(with_origin(parties[0].0, pi, reindented(profile, pi)));

        // The login: `html-mfa`'s, renamed, the address checked after the second factor.
        let mut login: Vec<String> = Vec::new();
        let mut in_actions = false;
        for l in &mfa {
            let t = l.trim();
            let pad = " ".repeat(indent_of(l));
            if t == format!("<id>{mfa_id}</id>") {
                login.push(format!("{pad}<id>{authenticator}</id>"));
            } else if t.starts_with("<description>") && !in_actions {
                login.push(format!("{pad}<description>Password and authenticator app, as your {domain} address</description>"));
            } else if t == "<authentication-actions>" {
                in_actions = true;
                login.push(l.clone());
            } else if t == "</authentication-actions>" && in_actions {
                for a in [
                    assess_id.as_str(),
                    ADDRESS_REFUSE,
                    ADDRESS_SEND,
                    ADDRESS_RECORD,
                    ADDRESS_LOOKUP,
                    ADDRESS_SUBJECT,
                ] {
                    login.push(leaf(pad.len() + 2, "login", a));
                }
                login.push(l.clone());
                in_actions = false;
            } else {
                login.push(l.clone());
            }
        }
        new_authenticators.extend(with_origin(parties[0].0, ai, reindented(login, ai)));

        new_actions.extend(with_origin(
            parties[0].0,
            xi,
            vec![
                open(xi, "authentication-action"),
                leaf(xi + 2, "id", &assess_id),
                format!("{}<script-transformer xmlns=\"https://curity.se/ns/ext-conf/script-transformer\">", " ".repeat(xi + 2)),
                leaf(xi + 4, "attributes-location", "subject-attributes"),
                leaf(xi + 4, "transformation-procedure", &assess_id),
                close(xi + 2, "script-transformer"),
                close(xi, "authentication-action"),
            ],
        ));
        new_endpoints.push(leaf(ri, "endpoints", &format!("saml-sso-{slug}")));
        assess.push((assess_id, ADDRESS_ASSESS_SCRIPT.replace("@DOMAIN@", domain)));
    }

    // What every door shares: the mailed code, and the actions that do not depend on the domain.
    let i = ai;
    let code = vec![
        open(i, "authenticator"),
        leaf(i + 2, "id", ADDRESS_CODE),
        leaf(i + 2, "description", "A code mailed to your address"),
        open(i + 2, "email"),
        leaf(i + 4, "account-manager", "default-account-manager"),
        open(i + 4, "send-otp-as-code"),
        leaf(i + 6, "otp-time-to-live", "600"),
        leaf(i + 6, "otp-length", "6"),
        close(i + 4, "send-otp-as-code"),
        close(i + 2, "email"),
        close(i, "authenticator"),
    ];
    new_authenticators.splice(0..0, with_origin(who, i, code));
    let i = xi;
    let ns = |tag: &str, ns: &str| {
        format!(
            "{}<{tag} xmlns=\"https://curity.se/ns/ext-conf/{ns}\">",
            " ".repeat(i + 2)
        )
    };
    let shared = vec![
        open(i, "authentication-action"),
        leaf(i + 2, "id", ADDRESS_REFUSE),
        ns("deny", "deny"),
        open(i + 4, "attribute-condition"),
        leaf(i + 6, "name", "addressRefused"),
        leaf(i + 6, "source", "subject-attributes"),
        close(i + 4, "attribute-condition"),
        close(i + 2, "deny"),
        close(i, "authentication-action"),
        open(i, "authentication-action"),
        leaf(i + 2, "id", ADDRESS_SEND),
        ns("multi-factor-condition", "multi-factor-condition"),
        open(i + 4, "attribute-enable-condition"),
        open(i + 6, "second-factor"),
        leaf(i + 8, "id", ADDRESS_CODE),
        close(i + 6, "second-factor"),
        leaf(
            i + 6,
            "allow-authentication-with-sso-for-second-factor",
            "false",
        ),
        leaf(i + 6, "attribute-name", "addressUnconfirmed"),
        leaf(i + 6, "attribute-source", "subject-attributes"),
        close(i + 4, "attribute-enable-condition"),
        close(i + 2, "multi-factor-condition"),
        close(i, "authentication-action"),
        open(i, "authentication-action"),
        leaf(i + 2, "id", ADDRESS_RECORD),
        ns("update-account", "update-account"),
        open(i + 4, "account-manager"),
        leaf(i + 6, "id", "default-account-manager"),
        close(i + 4, "account-manager"),
        open(i + 4, "operation"),
        leaf(i + 6, "name", "record-confirmed-address"),
        open(i + 6, "replace-attribute"),
        leaf(i + 8, "source-attribute-is-required", "false"),
        leaf(i + 8, "source-attribute-location", "subject-attributes"),
        leaf(i + 8, "source-attribute-path", "addressCandidate"),
        leaf(i + 8, "target-attribute-path", CONFIRMED_ADDRESS),
        close(i + 6, "replace-attribute"),
        close(i + 4, "operation"),
        close(i + 2, "update-account"),
        close(i, "authentication-action"),
        open(i, "authentication-action"),
        leaf(i + 2, "id", ADDRESS_LOOKUP),
        ns("lookup-account", "lookup-account"),
        open(i + 4, "account-manager"),
        leaf(i + 6, "id", "default-account-manager"),
        close(i + 4, "account-manager"),
        leaf(i + 4, "lookup-method", "by-username"),
        leaf(i + 4, "attribute-location", "subject-attributes"),
        close(i + 2, "lookup-account"),
        close(i, "authentication-action"),
        open(i, "authentication-action"),
        leaf(i + 2, "id", ADDRESS_SUBJECT),
        ns("script-transformer", "script-transformer"),
        leaf(i + 4, "attributes-location", "subject-attributes"),
        leaf(i + 4, "transformation-procedure", ADDRESS_SUBJECT),
        close(i + 2, "script-transformer"),
        close(i, "authentication-action"),
    ];
    new_actions.extend(with_origin(who, xi, shared));

    // Spliced bottom-up, so each index still points where it did.
    let mut at = vec![
        (profiles_close, new_profiles),
        (auth_close, new_authenticators),
        (actions_close, new_actions),
        (role_at + 1, new_endpoints),
    ];
    at.sort_by(|a, b| b.0.cmp(&a.0));
    for (pos, block) in at {
        lines.splice(pos..pos, block);
    }
    let mut out = lines.join("\n");
    for (id, script) in &assess {
        out = with_procedure(&out, who, "transformation-procedure", id, script)?;
    }
    with_procedure(
        &out,
        who,
        "transformation-procedure",
        ADDRESS_SUBJECT,
        ADDRESS_SUBJECT_SCRIPT,
    )
}

/// Extract the host/authority part of `<base-url>scheme://host</base-url>`, preserving any
/// `$bt{{ … }}` template expression and stripping any trailing `/`.
fn base_url_host(base: &str) -> Option<&str> {
    const OPEN: &str = "<base-url>";
    const CLOSE: &str = "</base-url>";
    let start = base.find(OPEN)? + OPEN.len();
    let end = base[start..].find(CLOSE)? + start;
    let url = base[start..end].trim();
    let (_, after_scheme) = url.split_once("://")?;
    let host = after_scheme.trim_end_matches('/');
    if host.is_empty() { None } else { Some(host) }
}

const QUALIFY_SUBJECT_SCRIPT: &str = include_str!("qualify-subject.js");

/// **A qualified-NameID door for each domain a SAML party names in `nameid-domain`**:
///
/// - a SAML profile of its own, copied from the base's without its comments, at
///   `/saml/sso/<domain>`, whose issuer Curity makes that endpoint's metadata URL
///   (`<base-url>/saml/sso/<domain>/metadata`), served by the same service role as `saml-sso`,
///   signing with `default-signing-key`, and taking `AuthnRequest`s by both `HTTP-Redirect`
///   (`<redirect/>`) and `HTTP-POST` (`<post/>`);
/// - its parties, answered by `HTTP-POST` to each one's ACS and pinned to
///   `<sign-in-authenticator>-<slug>`: a copy of the party's rendered `sign-in` authenticator
///   (`html-mfa` or `default-authenticator`) with `qualify-subject-<slug>` last, after
///   `subject-to-stored-username` and `require-mfa`. The subject, and so the SAML NameID and
///   `IDPEmail`, becomes `<subject>@<domain>` for a bare username and stays as it is stored when it
///   already contains `@`.
///
/// The base `saml-idp` profile (which keeps HTTP-POST only), the base authenticators and every
/// other party and door render unchanged.
fn nameid_domain_doors(
    base: &str,
    rendered: &str,
    contributions: &BTreeMap<String, Contribution>,
    floor: Option<SignIn>,
) -> Result<String, String> {
    let mut doors: BTreeMap<&str, Vec<(&String, &SamlServiceProvider)>> = BTreeMap::new();
    for (from, c) in contributions {
        for sp in &c.saml_service_provider {
            if let Some(d) = &sp.nameid_domain {
                doors.entry(d.as_str()).or_default().push((from, sp));
            }
        }
    }
    let Some(who) = doors.values().next().map(|p| p[0].0.as_str()) else {
        return Ok(rendered.to_string());
    };
    let mut lines: Vec<String> = rendered.split('\n').map(str::to_string).collect();
    let find = |lines: &[String], t: &str| lines.iter().position(|l| l.trim() == t);

    let base_profile = {
        let b: Vec<String> = base.split('\n').map(str::to_string).collect();
        let at = find(&b, "<id>saml-idp</id>").ok_or_else(|| {
            format!("`{who}` asks for a qualified-NameID door, and the provider's configuration has no SAML IdP profile `saml-idp` to copy")
        })?;
        let (s, e) =
            block_around(&b, at, "profile").ok_or("the base's SAML IdP profile is not closed")?;
        uncommented(&b[s..=e].join("\n"))
    };
    let indent_of = |l: &String| l.len() - l.trim_start().len();
    let profiles_close =
        find(&lines, "</profiles>").ok_or("the configuration has no `</profiles>`")?;
    let pi = indent_of(&lines[profiles_close]) + 2;
    let auth_close =
        find(&lines, "</authenticators>").ok_or("the configuration has no `</authenticators>`")?;
    let ai = indent_of(&lines[auth_close]) + 2;
    let first_action = find(&lines, "<authentication-action>")
        .ok_or("the configuration has no authentication actions")?;
    let actions_close = (first_action..lines.len())
        .find(|&i| lines[i].trim() == "</authentication-actions>")
        .ok_or("the base's authentication action list is not closed")?;
    let xi = indent_of(&lines[actions_close]) + 2;
    let role_at = find(&lines, "<endpoints>saml-sso</endpoints>").ok_or_else(|| {
        format!("`{who}` asks for a qualified-NameID door, and no service role serves `saml-sso` to serve it beside")
    })?;
    let ri = indent_of(&lines[role_at]);
    let role_insert_after = (role_at..lines.len())
        .take_while(|&i| lines[i].trim().starts_with("<endpoints>saml-sso"))
        .last()
        .unwrap_or(role_at);

    let mut new_profiles: Vec<String> = Vec::new();
    let mut new_authenticators: Vec<String> = Vec::new();
    let mut new_actions: Vec<String> = Vec::new();
    let mut new_endpoints: Vec<String> = Vec::new();
    let mut procedures: Vec<(&str, String, String)> = Vec::new();

    for (domain, parties) in &doors {
        let slug = door_slug(domain);
        let qualify_id = format!("qualify-subject-{slug}");
        let door_origin = parties[0].0.as_str();
        let issuer_override = if parties.iter().any(|(_, sp)| sp.https_issuer) {
            let host = base_url_host(base).ok_or_else(|| {
                format!(
                    "`{door_origin}` asks for an https issuer on `nameid-domain` door `{domain}`, \
                     and the provider's configuration has no `<base-url>` with a host to build it from"
                )
            })?;
            Some(format!("https://{host}/saml/sso/{domain}/metadata"))
        } else {
            None
        };

        // The profile: the base's, renamed, at its own endpoint, accepting HTTP-Redirect and
        // HTTP-POST, answering these parties.
        let mut profile: Vec<String> = Vec::new();
        let mut in_request_bindings = false;
        for l in &base_profile {
            let t = l.trim();
            let pad = " ".repeat(indent_of(l));
            match t {
                "<id>saml-idp</id>" => profile.push(format!("{pad}<id>saml-idp-{slug}</id>")),
                "<id>saml-sso</id>" => profile.push(format!("{pad}<id>saml-sso-{slug}</id>")),
                "<uri>/saml/sso</uri>" => {
                    profile.push(format!("{pad}<uri>/saml/sso/{domain}</uri>"))
                }
                "<request-bindings>" => {
                    in_request_bindings = true;
                    profile.push(l.clone());
                }
                "</request-bindings>" => {
                    in_request_bindings = false;
                    profile.push(l.clone());
                    if let Some(ref issuer) = issuer_override {
                        profile.push(leaf(pad.len(), "issuer-override", issuer));
                    }
                }
                "<post/>" if in_request_bindings => {
                    profile.push(format!("{pad}<redirect/>"));
                    profile.push(l.clone());
                }
                "</service-providers>" => {
                    let i = pad.len() + 2;
                    for (from, sp) in parties {
                        let base_auth = SignIn::effective(sp.sign_in, floor).authenticator();
                        let door_auth = format!("{base_auth}-{slug}");
                        let pinned =
                            format!("<allowed-authenticators>{base_auth}</allowed-authenticators>");
                        let door =
                            format!("<allowed-authenticators>{door_auth}</allowed-authenticators>");
                        let mut b = Vec::new();
                        let mut sp_bindings = false;
                        for x in service_provider(sp, floor, i) {
                            let xt = x.trim();
                            if xt == "<request-bindings>" {
                                sp_bindings = true;
                            } else if xt == "</request-bindings>" {
                                sp_bindings = false;
                            } else if xt == "<post/>" && sp_bindings {
                                let xpad = " ".repeat(x.len() - x.trim_start().len());
                                b.push(format!("{xpad}<redirect/>"));
                            }
                            b.push(x.replace(&pinned, &door));
                        }
                        profile.extend(with_origin(from, i, b));
                    }
                    profile.push(l.clone());
                }
                _ => profile.push(l.clone()),
            }
        }
        new_profiles.extend(with_origin(door_origin, pi, reindented(profile, pi)));

        // One door authenticator per distinct sign-in used on this door, cloned from the rendered
        // base authenticator with `qualify-subject-<slug>` appended last in `<authentication-actions>`.
        let mut seen_auth = BTreeSet::new();
        for (from, sp) in parties {
            let sign = SignIn::effective(sp.sign_in, floor);
            let base_auth = sign.authenticator();
            if !seen_auth.insert(base_auth) {
                continue;
            }
            let door_auth = format!("{base_auth}-{slug}");
            let auth_at = find(&lines, &format!("<id>{base_auth}</id>")).ok_or_else(|| {
                format!("`{from}` asks for a qualified-NameID door, and the provider's configuration has no `{base_auth}` to build its login from")
            })?;
            let (ms, me) = block_around(&lines, auth_at, "authenticator")
                .ok_or_else(|| format!("`{base_auth}` is not closed"))?;
            let source_auth = &lines[ms..=me];
            let desc = match sign {
                SignIn::Password => format!("Password, as your {domain} account"),
                SignIn::PasswordAndAuthenticatorApp => {
                    format!("Password and authenticator app, as your {domain} account")
                }
            };
            let mut login: Vec<String> = Vec::new();
            let mut in_actions = false;
            let mut chained = false;
            for l in source_auth {
                let t = l.trim();
                let pad = " ".repeat(indent_of(l));
                if t == format!("<id>{base_auth}</id>") {
                    login.push(format!("{pad}<id>{door_auth}</id>"));
                } else if t.starts_with("<description>") && !in_actions {
                    login.push(format!("{pad}<description>{desc}</description>"));
                } else if t == "<authentication-actions>" {
                    in_actions = true;
                    login.push(l.clone());
                } else if t == "</authentication-actions>" && in_actions {
                    login.push(leaf(pad.len() + 2, "login", &qualify_id));
                    login.push(l.clone());
                    in_actions = false;
                    chained = true;
                } else if t == "</authenticator>" && !chained {
                    let ci = pad.len() + 2;
                    login.extend([
                        open(ci, "authentication-actions"),
                        leaf(ci + 2, "login", &qualify_id),
                        close(ci, "authentication-actions"),
                    ]);
                    login.push(l.clone());
                } else {
                    login.push(l.clone());
                }
            }
            new_authenticators.extend(with_origin(from, ai, reindented(login, ai)));
        }

        new_actions.extend(with_origin(
            door_origin,
            xi,
            vec![
                open(xi, "authentication-action"),
                leaf(xi + 2, "id", &qualify_id),
                format!("{}<script-transformer xmlns=\"https://curity.se/ns/ext-conf/script-transformer\">", " ".repeat(xi + 2)),
                leaf(xi + 4, "attributes-location", "subject-attributes"),
                leaf(xi + 4, "transformation-procedure", &qualify_id),
                close(xi + 2, "script-transformer"),
                close(xi, "authentication-action"),
            ],
        ));
        new_endpoints.push(leaf(ri, "endpoints", &format!("saml-sso-{slug}")));
        procedures.push((
            door_origin,
            qualify_id,
            QUALIFY_SUBJECT_SCRIPT.replace("@DOMAIN@", domain),
        ));
    }

    let mut at = vec![
        (profiles_close, new_profiles),
        (auth_close, new_authenticators),
        (actions_close, new_actions),
        (role_insert_after + 1, new_endpoints),
    ];
    at.sort_by(|a, b| b.0.cmp(&a.0));
    for (pos, block) in at {
        lines.splice(pos..pos, block);
    }
    let mut out = lines.join("\n");
    for (from, id, script) in &procedures {
        out = with_procedure(&out, from, "transformation-procedure", id, script)?;
    }
    Ok(out)
}

const INTROSPECT_JWT: &str = "introspect-access-token-jwt";
const INTROSPECT_JWT_FLOW: &str = "oauth-introspect-application-jwt";
const INTROSPECT_JWT_SCRIPT: &str = include_str!("introspect-jwt.js");

/// **Only an access token is exchanged for a JWT** when an introspection asks for
/// `application/jwt`. Curity's own procedure looks at whether the token is active and not at what
/// it is for, so it answers a valid refresh token with a signed JWT that says `purpose:
/// "access_token"`. This puts `introspect-access-token-jwt` on every `oauth-introspect` endpoint
/// instead, which gives a JWT only when `purpose === "access_token"` and answers `{ active: false
/// }` (`204 No Content`) for anything else.
///
/// A base with no introspection endpoint is left as it is.
fn introspect_access_token_jwt(rendered: &str) -> Result<String, String> {
    let lines: Vec<&str> = rendered.split('\n').collect();
    if !lines
        .iter()
        .any(|l| l.trim() == "<endpoint-kind>oauth-introspect</endpoint-kind>")
    {
        return Ok(rendered.to_string());
    }
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 12);
    for line in &lines {
        out.push((*line).to_string());
        if line.trim() == "<endpoint-kind>oauth-introspect</endpoint-kind>" {
            let indent = line.len() - line.trim_start().len();
            out.extend([
                open(indent, "introspect-endpoint-procedures"),
                leaf(indent + 2, "flow", INTROSPECT_JWT_FLOW),
                leaf(indent + 2, "procedure", INTROSPECT_JWT),
                close(indent, "introspect-endpoint-procedures"),
            ]);
        }
    }
    with_token_procedure(
        &out.join("\n"),
        "the base",
        INTROSPECT_JWT,
        INTROSPECT_JWT_FLOW,
        INTROSPECT_JWT_SCRIPT,
    )
}

const SUBJECT_LOOKUP: &str = "subject-lookup";
const SUBJECT_SWAP: &str = "subject-to-account-id";
const SUBJECT_SCRIPT: &str = include_str!("subject.js");
const CLAIMS_PROVIDER: &str = "account-manager-claims-provider";
const CLAIMS_SCRIPT: &str = include_str!("claims.js");

/// **The account's id as `sub`, and its claims found by that id**:
///
/// - two actions, `lookup-account` by username and then a script that sets the subject to
///   `account.id`, are added last to every password form's login, so they run after `require-mfa`,
///   which finds the account by its username;
/// - the claims provider every claim names, `account-manager-claims-provider`, is replaced under
///   the same id by a script that finds the account with `getById`: the account manager's own
///   provider looks the subject up as a username and returns nothing for an id;
/// - `email` is no longer transformed from the SCIM `emails` list, since the script hands it over
///   as the string OpenID Connect specifies.
///
/// A refresh keeps the subject and the claims as they were issued, as the product does with any
/// provider.
fn account_id_subject(rendered: &str, from: &str) -> Result<String, String> {
    let lines: Vec<&str> = rendered.split('\n').collect();
    let first_action = lines
        .iter()
        .position(|l| l.trim() == "<authentication-action>")
        .ok_or_else(|| {
            format!("`{from}`: the provider's configuration declares no authentication action list")
        })?;
    let actions_close = (first_action..lines.len())
        .find(|&i| lines[i].trim() == "</authentication-actions>")
        .ok_or_else(|| format!("`{from}`: the authentication action list is not closed"))?;

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 60);
    let mut in_authenticator = false;
    let mut password_form = false;
    let mut chained = false;
    let mut in_claims_provider = false;
    let mut provider_lines: Vec<&str> = Vec::new();
    let mut in_script_claim = false;
    let mut skipping_transformation = false;
    let mut swapped_provider = false;
    let mut logins = 0;
    for (n, line) in lines.iter().enumerate() {
        let t = line.trim();
        let indent = line.len() - line.trim_start().len();

        // The two actions, declared beside `require-mfa`.
        if n == actions_close {
            let i = indent + 2;
            out.extend(with_origin(from, i, vec![
                open(i, "authentication-action"),
                leaf(i + 2, "id", SUBJECT_LOOKUP),
                format!("{}<lookup-account xmlns=\"https://curity.se/ns/ext-conf/lookup-account\">", " ".repeat(i + 2)),
                open(i + 4, "account-manager"),
                leaf(i + 6, "id", "default-account-manager"),
                close(i + 4, "account-manager"),
                leaf(i + 4, "lookup-method", "by-username"),
                leaf(i + 4, "attribute-location", "subject-attributes"),
                close(i + 2, "lookup-account"),
                close(i, "authentication-action"),
                open(i, "authentication-action"),
                leaf(i + 2, "id", SUBJECT_SWAP),
                format!("{}<script-transformer xmlns=\"https://curity.se/ns/ext-conf/script-transformer\">", " ".repeat(i + 2)),
                leaf(i + 4, "attributes-location", "subject-attributes"),
                leaf(i + 4, "transformation-procedure", SUBJECT_SWAP),
                close(i + 2, "script-transformer"),
                close(i, "authentication-action"),
            ]));
        }

        // Each password form's login runs them last.
        if t == "<authenticator>" {
            in_authenticator = true;
            password_form = false;
            chained = false;
        } else if in_authenticator && t.starts_with("<html-form ") {
            password_form = true;
        } else if in_authenticator && password_form && t == "</authentication-actions>" && !chained
        {
            let i = indent + 2;
            out.push(leaf(i, "login", SUBJECT_LOOKUP));
            out.push(leaf(i, "login", SUBJECT_SWAP));
            chained = true;
            logins += 1;
        } else if t == "</authenticator>" {
            if password_form && !chained {
                let i = indent + 2;
                out.extend(with_origin(
                    from,
                    i,
                    vec![
                        open(i, "authentication-actions"),
                        leaf(i + 2, "login", SUBJECT_LOOKUP),
                        leaf(i + 2, "login", SUBJECT_SWAP),
                        close(i, "authentication-actions"),
                    ],
                ));
                logins += 1;
            }
            in_authenticator = false;
        }

        // The claims provider, replaced whole under its own id.
        if t == "<claims-value-provider>" {
            in_claims_provider = true;
            provider_lines.clear();
        }
        if in_claims_provider {
            provider_lines.push(line);
            if t == "</claims-value-provider>" {
                in_claims_provider = false;
                if provider_lines
                    .iter()
                    .any(|l| l.trim() == format!("<id>{CLAIMS_PROVIDER}</id>"))
                {
                    let i = indent;
                    out.extend(with_origin(from, i, vec![
                        open(i, "claims-value-provider"),
                        leaf(i + 2, "id", CLAIMS_PROVIDER),
                        format!("{}<script-claims-provider xmlns=\"https://curity.se/ns/ext-conf/script-claims-provider\">", " ".repeat(i + 2)),
                        open(i + 4, "account-manager"),
                        leaf(i + 6, "id", "default-account-manager"),
                        close(i + 4, "account-manager"),
                        open(i + 4, "data-source"),
                        leaf(i + 6, "data-source", "default-datasource"),
                        close(i + 4, "data-source"),
                        leaf(i + 4, "procedure", CLAIMS_PROVIDER),
                        close(i + 2, "script-claims-provider"),
                        close(i, "claims-value-provider"),
                    ]));
                    swapped_provider = true;
                } else {
                    out.extend(provider_lines.iter().map(|l| l.to_string()));
                }
            }
            continue;
        }

        // `email`, `given_name` and `family_name` take the script's strings as they are. The base's
        // transforms for the two names read `name.givenName` off the account's name object, and the
        // script sends `name` as one string, so they would return null.
        if t == "<name>email</name>"
            || t == "<name>given_name</name>"
            || t == "<name>family_name</name>"
        {
            in_script_claim = true;
        } else if t == "</claim>" {
            in_script_claim = false;
        }
        if in_script_claim && t == "<transformation>" {
            skipping_transformation = true;
            continue;
        }
        if skipping_transformation {
            if t == "</transformation>" {
                skipping_transformation = false;
            }
            continue;
        }

        out.push((*line).to_string());
    }
    if logins == 0 || !swapped_provider {
        return Err(format!(
            "`{from}` asks for the account id as subject, and the provider's configuration has \
             {logins} password form(s) to chain it to and {} claims provider `{CLAIMS_PROVIDER}`",
            if swapped_provider { "a" } else { "no" }
        ));
    }
    let with_swap = with_procedure(
        &out.join("\n"),
        from,
        "transformation-procedure",
        SUBJECT_SWAP,
        SUBJECT_SCRIPT,
    )?;
    with_procedure(
        &with_swap,
        from,
        "claims-provider-procedure",
        CLAIMS_PROVIDER,
        CLAIMS_SCRIPT,
    )
}

/// **Under a floor, every other password form's sign-up is closed to people who aren't signed in.**
/// Such a form isn't a way around the floor, since the account store, the confirmation of the
/// address and the floor at sign-in are the same either way. But it would be a public page that
/// nothing links to. Curity's `required-authenticator-for-registration` closes it: the page
/// redirects to the floor's login and a POST creates nothing, while the floor's own sign-up stays
/// open.
fn registration_behind(rendered: &str, least: SignIn) -> String {
    let floor_id = least.authenticator();
    let lines: Vec<&str> = rendered.split('\n').collect();
    let mut out = Vec::with_capacity(lines.len() + 4);
    let mut id: Option<&str> = None;
    let mut password_form = false;
    for line in &lines {
        let t = line.trim();
        if t == "<authenticator>" {
            id = None;
            password_form = false;
        } else if id.is_none() && t.starts_with("<id>") && t.ends_with("</id>") {
            id = Some(&t[4..t.len() - 5]);
        } else if t.starts_with("<html-form ") {
            password_form = true;
        } else if t == "</authenticator>" && password_form && id.is_some_and(|i| i != floor_id) {
            let i = line.len() - line.trim_start().len() + 2;
            out.push(leaf(i, "required-authenticator-for-registration", floor_id));
        }
        out.push((*line).to_string());
    }
    out.join("\n")
}

/// The provider id every reference below names, the throttlers password reset, activation and
/// OptinMfa recovery-code verification use, and the one every message the provider sends passes
/// through.
const EMAIL_PROVIDER: &str = "default-email-provider";
const RESET_THROTTLER: &str = "password-reset";
const ACTIVATION_THROTTLER: &str = "activation";
const MAIL_THROTTLER: &str = "email";
#[cfg(test)]
const RECOVERY_CODE_THROTTLER: &str = "recovery-code";

/// **The one sender's mail**, spliced where the base's own elements say: the provider before
/// `</facilities>`, its throttlers into `<throttlers>` (or a new `<throttlers>` before
/// `</facilities>` where the base has none), the zone's default before `</default-zone>`, the
/// reset throttler into every password form, and verification into `<enable-registration>`.
fn mailed(
    rendered: String,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let Some((from, email)) = contributions
        .iter()
        .find_map(|(f, c)| c.email.first().map(|e| (f.as_str(), e)))
    else {
        return Ok(rendered);
    };
    let domain = sender_domain(&email.sender)
        .ok_or_else(|| format!("`{from}`: sender `{}` is not an address", email.sender))?;
    let lines: Vec<&str> = rendered.split('\n').collect();
    let only = |tag: &str| -> Result<(usize, usize), String> {
        let hits: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].trim() == tag)
            .collect();
        let [i] = hits[..] else {
            return Err(format!(
                "`{from}` contributes an email sender, and the base carries `{tag}` {} time(s) \
                 where it needs exactly one",
                hits.len()
            ));
        };
        Ok((i, lines[i].len() - lines[i].trim_start().len()))
    };
    let (facilities, fi) = only("</facilities>")?;
    let (zone, zi) = only("</default-zone>")?;
    let throttlers_hits: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].trim() == "</throttlers>")
        .collect();
    let existing_throttlers = match throttlers_hits.as_slice() {
        [] => None,
        [t] => Some((*t, lines[*t].len() - lines[*t].trim_start().len())),
        several => {
            return Err(format!(
                "`{from}` contributes an email sender, and the base carries `</throttlers>` {} \
                 time(s) where it may have at most one",
                several.len()
            ));
        }
    };
    let forms: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].trim() == "</html-form>")
        .collect();
    if forms.is_empty() {
        return Err(format!(
            "`{from}` contributes an email sender, and the base has no password form to throttle \
             resets on"
        ));
    }

    let i = fi + 2;
    let mut provider = vec![
        open(i, "email-providers"),
        open(i + 2, "email-provider"),
        leaf(i + 4, "id", EMAIL_PROVIDER),
        leaf(i + 4, "throttler", MAIL_THROTTLER),
        open(i + 4, "smtp"),
        format!(
            "{}<smtp-host>$bt{{{{ config::links.mail.host }}}}</smtp-host>",
            " ".repeat(i + 6)
        ),
        format!(
            "{}<smtp-port>$bt{{{{ config::links.mail.port }}}}</smtp-port>",
            " ".repeat(i + 6)
        ),
        leaf(i + 6, "default-sender", &email.sender),
        leaf(i + 6, "message-id-domain", domain),
        format!(
            "{}<username>$bt{{{{ secrets::links.mail.username }}}}</username>",
            " ".repeat(i + 6)
        ),
        format!(
            "{}<password>$bt{{{{ secrets::links.mail.password }}}}</password>",
            " ".repeat(i + 6)
        ),
        close(i + 4, "smtp"),
        close(i + 2, "email-provider"),
        close(i, "email-providers"),
    ];
    // **Three throttlers, kept in the account store** so a restart doesn't reset a count, each
    // counting per account.
    //
    // `password-reset` and `activation`: five an hour each, enough for a person who mistyped twice
    // and too few to flood an inbox. Each sits at its own form, so a person who meets it is told
    // they have tried too often.
    //
    // `email`: twenty messages an hour through the provider itself, a backstop nobody is meant to
    // meet. "Forgot username" has no throttler of its own in this product, so this is the only
    // limit on it, and the product shows a refusal here as **"Internal error"**, both to the person
    // and in the log. A lower number would put that error in front of people who only asked twice
    // too often.
    let throttler = |ti: usize, id: &str, max: &str| {
        vec![
            open(ti, "throttler"),
            leaf(ti + 2, "id", id),
            open(ti + 2, "rate-intervals"),
            open(ti + 4, "rate-interval"),
            leaf(ti + 6, "interval", "3600"),
            leaf(ti + 6, "max-allowed-attempts", max),
            close(ti + 4, "rate-interval"),
            close(ti + 2, "rate-intervals"),
            leaf(ti + 2, "bucket", "default-datasource"),
            close(ti, "throttler"),
        ]
    };
    let ti = existing_throttlers.map_or(i + 2, |(_, ind)| ind + 2);
    let mut mail_throttlers = Vec::new();
    mail_throttlers.extend(throttler(ti, RESET_THROTTLER, "5"));
    mail_throttlers.extend(throttler(ti, ACTIVATION_THROTTLER, "5"));
    mail_throttlers.extend(throttler(ti, MAIL_THROTTLER, "20"));
    if existing_throttlers.is_none() {
        provider.push(open(i, "throttlers"));
        provider.extend(mail_throttlers.clone());
        provider.push(close(i, "throttlers"));
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 40);
    for (n, line) in lines.iter().enumerate() {
        if let Some((t_close, _)) = existing_throttlers
            && n == t_close
        {
            out.extend(with_origin(from, ti, mail_throttlers.clone()));
        }
        if n == facilities {
            out.extend(with_origin(from, i, provider.clone()));
        }
        if n == zone {
            out.extend(with_origin(
                from,
                zi + 2,
                vec![leaf(zi + 2, "email-provider", EMAIL_PROVIDER)],
            ));
        }
        if forms.contains(&n) {
            let fi = line.len() - line.trim_start().len() + 2;
            out.extend(with_origin(
                from,
                fi,
                vec![
                    open(fi, "password-reset-throttler-service"),
                    leaf(fi + 2, "throttler", RESET_THROTTLER),
                    close(fi, "password-reset-throttler-service"),
                ],
            ));
        }
        out.push((*line).to_string());
    }
    let out = out.join("\n");
    if !email.verify_registration {
        return Ok(out);
    }
    const UNVERIFIED: &str =
        "<account-verification-method>no-verification</account-verification-method>";
    let [at] = out
        .match_indices(UNVERIFIED)
        .map(|(at, _)| at)
        .collect::<Vec<_>>()[..]
    else {
        return Err(format!(
            "`{from}` asks for registrations to be verified, and the base does not carry exactly \
             one `{UNVERIFIED}` to replace"
        ));
    };
    let indent = out[..at].rsplit('\n').next().map_or(0, str::len);
    let pad = " ".repeat(indent);
    // **The order matters here**: Curity's schema wants the two periods directly after the method
    // and refuses children that arrive out of order. Both are written only when asked for, so an
    // unset one keeps the product's own default.
    let mut extra = String::new();
    if let Some(seconds) = email.unverified_account_period {
        extra.push_str(&format!(
            "{pad}<max-unverified-account-period>{seconds}</max-unverified-account-period>\n"
        ));
    }
    if let Some(seconds) = email.verification_period {
        extra.push_str(&format!(
            "{pad}<max-verification-period>{seconds}</max-verification-period>\n"
        ));
    }
    Ok(format!(
        "{}<account-verification-method>{}</account-verification-method>\n\
         {extra}\
         {pad}<email-provider>{EMAIL_PROVIDER}</email-provider>\n\
         {pad}<throttler-service>\n\
         {pad}  <throttler>{ACTIVATION_THROTTLER}</throttler>\n\
         {pad}</throttler-service>{}",
        &out[..at],
        email.verification.method(),
        &out[at + UNVERIFIED.len()..]
    ))
}

/// The domain of a bare address, or `None` where it is not one: one `@`, both sides present,
/// and nothing a header would read as a display name or a second address.
fn sender_domain(sender: &str) -> Option<&str> {
    let (local, domain) = sender.split_once('@')?;
    let plain = |s: &str| !s.is_empty() && !s.contains(['@', '<', '>', ',', ' ', '"']);
    (plain(local) && plain(domain) && domain.contains('.')).then_some(domain)
}

/// **The subject, qualified into the address the federated party matches on.**
///
/// Written onto the profile's `IDPEmail` attribute rather than onto a service provider,
/// because that is where the attribute lives — one transformation serves every party. That
/// is also why two parties asking for different domains is refused rather than merged: the
/// config has one place to put the answer, so there can only be one.
fn qualified(
    rendered: String,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let mut wanted: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (from, c) in contributions {
        for sp in &c.saml_service_provider {
            if let Some(d) = &sp.subject_domain {
                wanted.entry(d.as_str()).or_default().push(from.as_str());
            }
        }
    }
    if wanted.len() > 1 {
        let mut named: Vec<String> = wanted
            .iter()
            .map(|(d, who)| format!("`{d}` from {}", who.join(", ")))
            .collect();
        named.sort();
        return Err(format!(
            "the assertion carries one subject domain, and {} are asked for: {}",
            wanted.len(),
            named.join("; ")
        ));
    }
    let Some((domain, from)) = wanted.iter().next().map(|(d, w)| (*d, w[0])) else {
        return Ok(rendered);
    };

    const NAME: &str = "<name>IDPEmail</name>";
    const OPEN: &str = "<value-transformation-procedure>";
    const CLOSE: &str = "</value-transformation-procedure>";
    let at = rendered.find(NAME).ok_or_else(|| {
        format!(
            "`{from}` asks for a subject domain, but the provider's configuration states no \
             `IDPEmail` attribute to qualify"
        )
    })?;
    let open = rendered[at..].find(OPEN).ok_or_else(|| {
        format!("`{from}`: the provider's `IDPEmail` carries no transformation to replace")
    })? + at
        + OPEN.len();
    let close = rendered[open..]
        .find(CLOSE)
        .ok_or_else(|| format!("`{from}`: that transformation is not closed"))?
        + open;

    // **Adds the domain to a bare subject and leaves an address alone.** An account whose username
    // already carries the domain would otherwise be asserted as
    // `alice@member.acme.example@member.acme.example`, which Entra refuses with a message that
    // names neither the account nor the cause.
    let js = format!(
        "function transform(attributes) {{\n             var subject = attributes.subject;\n             return subject.indexOf('@') === -1 ? subject + '@{domain}' : subject;\n}}\n"
    );
    Ok(format!(
        "{}{}{}",
        &rendered[..open],
        b64_encode(js.as_bytes()),
        &rendered[close..]
    ))
}

/// The base's account shape, replaced by the one system that claims it.
fn registered(
    rendered: String,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let Some((from, reg)) = contributions
        .iter()
        .find_map(|(f, c)| c.registration.first().map(|r| (f.as_str(), r)))
    else {
        return Ok(rendered);
    };
    const OPEN: &str = "<username-is-email>";
    const CLOSE: &str = "</username-is-email>";
    let at = rendered.find(OPEN).ok_or_else(|| {
        format!(
            "`{from}` contributes a registration shape, but the provider's configuration \
             declares no `username-is-email` to set"
        )
    })?;
    let open = at + OPEN.len();
    let close = rendered[open..]
        .find(CLOSE)
        .ok_or_else(|| format!("`{from}`: the provider's `username-is-email` is not closed"))?
        + open;
    let shaped = format!(
        "{}{}{}",
        &rendered[..open],
        reg.username_is_email,
        &rendered[close..]
    );
    if reg.usernames_are_local_parts {
        local_parts_only(&shaped, from, USERNAME_RULE, USERNAME_SCRIPT)
    } else if reg.usernames_are_upn_local_parts {
        local_parts_only(&shaped, from, UPN_RULE, UPN_SCRIPT)
    } else {
        Ok(shaped)
    }
}

/// **A system's note in front of the vendor's line `key`**, on one of the enrolment pages.
fn noted(
    base: &str,
    contributions: &BTreeMap<String, Contribution>,
    key: &str,
    pick: fn(&EnrolmentNotes) -> Option<&str>,
) -> Result<String, String> {
    let claimants: Vec<(&str, &EnrolmentNotes)> = contributions
        .iter()
        .filter_map(|(f, c)| c.enrolment_notes.first().map(|n| (f.as_str(), n)))
        .collect();
    if claimants.len() > 1 || contributions.values().any(|c| c.enrolment_notes.len() > 1) {
        return Err(format!(
            "enrolment pages carry one system's notes, and they are contributed more than once: {}",
            claimants
                .iter()
                .map(|(f, _)| *f)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let Some(note) = claimants
        .first()
        .and_then(|(f, n)| pick(n).map(|t| (*f, t)))
    else {
        return Ok(base.to_string());
    };
    let (from, text) = note;
    let text = text.trim();
    if text.is_empty()
        || text
            .chars()
            .any(|c| matches!(c, '<' | '>' | '&' | '\\' | '\n' | '\r' | '{' | '}'))
    {
        return Err(format!(
            "`{from}`: an enrolment note is one line of plain text, without markup, braces or \
             backslashes: {text:?}"
        ));
    }
    let mut replaced = false;
    let out: Vec<String> = base
        .split('\n')
        .map(|l| match l.strip_prefix(key) {
            Some(vendor) => {
                replaced = true;
                format!("{key}{text} {vendor}")
            }
            None => l.to_string(),
        })
        .collect();
    if !replaced {
        return Err(format!(
            "`{from}`: the messages base has no `{key}` line to put the note in front of"
        ));
    }
    Ok(out.join("\n"))
}

/// The line in the sign-in and sign-up templates that becomes the lowercasing script.
const LOWERCASE_MARKER: &str = "##@LOWERCASE_USERNAME@";

/// **The username lowercased as it is typed, where usernames are local parts**, so somebody who
/// types `Alice` signs up and signs in as `alice`. Curity has nothing on the server that rewrites a
/// username before it is looked up, so the page does it, and the server's rule at sign-up still
/// refuses capitals from anything that isn't a browser. Elsewhere the marker line is removed and
/// the page is the vendor's.
///
/// The script runs under the page's CSP nonce, as the vendor's own inline scripts do.
fn lowercased(
    base: &str,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    if !base.lines().any(|l| l.trim() == LOWERCASE_MARKER) {
        return Err(format!(
            "the template has no `{LOWERCASE_MARKER}` line to render"
        ));
    }
    let wanted = contributions
        .values()
        .any(|c| c.registration.iter().any(|r| r.usernames_are_local_parts));
    let script = "<script type=\"text/javascript\" $!nonceAttr>\n\
(function () {\n\
    var field = document.getElementById(\"userName\");\n\
    if (!field) { return; }\n\
    var fold = function () {\n\
        var at = field.selectionStart;\n\
        var lower = field.value.toLowerCase();\n\
        if (lower !== field.value) {\n\
            field.value = lower;\n\
            try { field.setSelectionRange(at, at); } catch (e) {}\n\
        }\n\
    };\n\
    field.addEventListener(\"input\", fold);\n\
    if (field.form) { field.form.addEventListener(\"submit\", fold); }\n\
    fold();\n\
})();\n\
</script>";
    Ok(base
        .split('\n')
        .filter_map(|l| {
            if l.trim() != LOWERCASE_MARKER {
                Some(l.to_string())
            } else if wanted {
                Some(script.to_string())
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// The validation procedure's id, and the script it runs.
const USERNAME_RULE: &str = "username-is-a-local-part";
const USERNAME_SCRIPT: &str = include_str!("username.js");
const UPN_RULE: &str = "username-is-a-upn-local-part";
const UPN_SCRIPT: &str = include_str!("upn.js");

/// **A username is what an address's local part may be, where a system asks for it**: no `@`, the
/// characters RFC 5322 allows in a dot-atom, at most 64 of them, so an address can later be formed
/// from any of them. The server checks it and not only the form, since the sign-up endpoint takes a
/// POST from anything.
///
/// **Where it is checked**: Curity runs a request validation for a sign-up at the request-subpath
/// `index` of the registration endpoint. Every authenticator with a password form gets it, since
/// each has its own sign-up page.
fn local_parts_only(
    rendered: &str,
    from: &str,
    rule: &str,
    script: &str,
) -> Result<String, String> {
    let lines: Vec<&str> = rendered.split('\n').collect();
    let mut out = Vec::with_capacity(lines.len() + 20);
    let mut in_authenticator = false;
    let mut password_form = false;
    let mut guarded = 0;
    for line in &lines {
        let t = line.trim();
        let indent = line.len() - line.trim_start().len();
        if t == "<authenticator>" {
            in_authenticator = true;
            password_form = false;
        } else if in_authenticator && t.starts_with("<html-form ") {
            password_form = true;
        } else if t == "</authenticator>" {
            if password_form {
                let i = indent + 2;
                out.extend(with_origin(
                    from,
                    i,
                    vec![
                        open(i, "request-validations"),
                        open(i + 2, "request-validation"),
                        leaf(i + 4, "request-subpath", "index"),
                        leaf(i + 4, "endpoint", "authentication-service-registration"),
                        leaf(i + 4, "http-method", "post"),
                        leaf(i + 4, "validation-procedure", rule),
                        close(i + 2, "request-validation"),
                        close(i, "request-validations"),
                    ],
                ));
                guarded += 1;
            }
            in_authenticator = false;
        }
        out.push((*line).to_string());
    }
    if guarded == 0 {
        return Err(format!(
            "`{from}` says usernames are not addresses, and the provider's configuration has no \
             password form to check them at"
        ));
    }
    with_procedure(&out.join("\n"), from, "validation-procedure", rule, script)
}

/// **One `<procedures>` for every procedure a construct adds**: into the base's own list where
/// it has one, else a new list before `</processing>`. Two constructs each opening a list would
/// declare the container twice, which the product refuses.
fn with_procedure(
    rendered: &str,
    from: &str,
    kind: &str,
    id: &str,
    script: &str,
) -> Result<String, String> {
    with_procedure_in(rendered, from, kind, id, None, script)
}

fn with_token_procedure(
    rendered: &str,
    from: &str,
    id: &str,
    flow: &str,
    script: &str,
) -> Result<String, String> {
    with_procedure_in(rendered, from, "token-procedure", id, Some(flow), script)
}

fn with_procedure_in(
    rendered: &str,
    from: &str,
    kind: &str,
    id: &str,
    flow: Option<&str>,
    script: &str,
) -> Result<String, String> {
    let lines: Vec<&str> = rendered.split('\n').collect();
    let at = |tag: &str| {
        (0..lines.len())
            .filter(|&i| lines[i].trim() == tag)
            .collect::<Vec<_>>()
    };
    let (procedures, processing) = (at("</procedures>"), at("</processing>"));
    let (target, list, inner) = match (&procedures[..], &processing[..]) {
        ([n], _) => (
            *n,
            false,
            lines[*n].len() - lines[*n].trim_start().len() + 2,
        ),
        ([], [n]) => (*n, true, lines[*n].len() - lines[*n].trim_start().len() + 2),
        _ => {
            return Err(format!(
                "`{from}` needs a {kind}, and the provider's configuration has no single \
                 `</procedures>` or `</processing>` to declare it in"
            ));
        }
    };
    let i = if list { inner + 2 } else { inner };
    let mut block = vec![open(i, kind), leaf(i + 2, "id", id)];
    if let Some(f) = flow {
        block.push(leaf(i + 2, "flow", f));
    }
    block.push(leaf(i + 2, "script", &b64_encode(script.as_bytes())));
    block.push(close(i, kind));
    if list {
        block.insert(0, open(inner, "procedures"));
        block.push(close(inner, "procedures"));
    }
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + block.len() + 1);
    for (n, line) in lines.iter().enumerate() {
        if n == target {
            out.extend(with_origin(
                from,
                if list { inner } else { i },
                block.clone(),
            ));
        }
        out.push((*line).to_string());
    }
    Ok(out.join("\n"))
}

/// The base's logo and palette, replaced by the one system that claims them.
///
/// **What `_configured_logo_email_path` says when a system wants no mark in its mail.** A word and
/// not an empty string, because the product's schema refuses an empty value, and without the entry
/// the product puts in its own logo. `file-config/main/logo-email.vm` looks for exactly this word,
/// so the two must agree.
const NO_MAIL_LOGO: &str = "none";

fn branded(
    rendered: String,
    contributions: &BTreeMap<String, Contribution>,
) -> Result<String, String> {
    let Some((from, brand)) = contributions
        .iter()
        .find_map(|(f, c)| c.brand.first().map(|b| (f.as_str(), b)))
    else {
        return Ok(rendered);
    };
    let mut out = rendered;
    out =
        replace_template_variable(&out, "_configured_logo_path", &brand.logo).ok_or_else(|| {
            format!(
                "`{from}` contributes a brand, but the provider's configuration declares no \
             `_configured_logo_path` to put it in"
            )
        })?;
    // **An empty `logo-email` means no mark in the mail, and absent means the page's.** The page's
    // is a `data:` URI, which suits a login page and not a message: many mail programs show no SVG,
    // it would be most of the message, and a filter can't look into it. So a system can say "none".
    //
    // **It takes a word of its own, because the two obvious ways fail.** Curity's schema refuses an
    // empty `<value></value>`, and the server doesn't start. Without the entry, the product's
    // `settings-defaults.vm` sets `$logo_email_path` to *its own* logo.
    out = replace_template_variable(
        &out,
        "_configured_logo_email_path",
        match brand.logo_email.as_deref() {
            Some("") => NO_MAIL_LOGO,
            Some(own) => own,
            None => &brand.logo,
        },
    )
    .ok_or_else(|| {
        format!(
            "`{from}` contributes a brand, but the provider's configuration declares no \
             `_configured_logo_email_path` to put it in"
        )
    })?;
    if let Some(name) = &brand.name {
        out = replace_totp_issuer(&out, name).ok_or_else(|| {
            format!(
                "`{from}` contributes a brand `name`, but the provider's configuration carries no \
                 TOTP `<issuer>` to put it in"
            )
        })?;
    }
    if let Some(css) = &brand.theme_css {
        out = append_theme_css(&out, css).ok_or_else(|| {
            format!(
                "`{from}` contributes `theme-css`, but the provider's configuration carries no \
                 `<theme-css-properties>` to append it to"
            )
        })?;
    }
    Ok(out)
}

/// Replace the text of the TOTP authenticator's `<issuer>`, the one element of that name the
/// base carries inside a `<generated-key-config>`.
fn replace_totp_issuer(rendered: &str, name: &str) -> Option<String> {
    let at = rendered.find("<generated-key-config>")?;
    let open = at + rendered[at..].find("<issuer>")? + "<issuer>".len();
    let close = open + rendered[open..].find("</issuer>")?;
    let escaped = name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Some(format!(
        "{}{escaped}{}",
        &rendered[..open],
        &rendered[close..]
    ))
}

/// Replace the `<value>` of the named `<template-variables>` entry, wherever it sits.
/// Textual because the base is text here and an XML tree would be a second model of one
/// document; narrow because it matches the name element and then the next value element.
fn replace_template_variable(xml: &str, name: &str, value: &str) -> Option<String> {
    let at = xml.find(&format!("<name>{name}</name>"))?;
    let open = xml[at..].find("<value>")? + at + "<value>".len();
    let close = xml[open..].find("</value>")? + open;
    Some(format!("{}{}{}", &xml[..open], value, &xml[close..]))
}

/// Append to the default theme's stylesheet, which the format holds base64-encoded.
fn append_theme_css(xml: &str, css: &str) -> Option<String> {
    const OPEN: &str = "<theme-css-properties>";
    const CLOSE: &str = "</theme-css-properties>";
    let open = xml.find(OPEN)? + OPEN.len();
    let close = xml[open..].find(CLOSE)? + open;
    let base = b64_decode(xml[open..close].trim())?;
    let joined = format!("{}\n{css}\n", String::from_utf8(base).ok()?);
    Some(format!(
        "{}{}{}",
        &xml[..open],
        b64_encode(joined.as_bytes()),
        &xml[close..]
    ))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// **RFC 4648 base64, written here**, so this crate needs nothing but serde and toml where the
/// deploy builds it. The standard's own test vectors check both directions below.
fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let mut bits: Vec<u8> = Vec::with_capacity(text.len());
    for c in text.bytes() {
        if c.is_ascii_whitespace() || c == b'=' {
            continue;
        }
        bits.push(B64.iter().position(|d| *d == c)? as u8);
    }
    let mut out = Vec::with_capacity(bits.len() * 3 / 4);
    for chunk in bits.chunks(4) {
        let mut n: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            n |= u32::from(*v) << (18 - 6 * i);
        }
        for i in 0..chunk.len().saturating_sub(1) {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// **Everything that would otherwise surface as curity refusing to boot**, checked where
/// the reason can still name the contributor.
fn check(base: &str, contributions: &BTreeMap<String, Contribution>) -> Result<(), String> {
    let mut problems = Vec::new();
    let floor = floor(contributions);
    let deleters: Vec<&str> = contributions
        .iter()
        .filter(|(_, c)| !c.account_deletion.is_empty())
        .map(|(f, _)| f.as_str())
        .collect();
    if deleters.len() > 1 || contributions.values().any(|c| c.account_deletion.len() > 1) {
        problems.push(format!(
            "a server has one answer to whether accounts may be deleted, and it is contributed \
             more than once: {}",
            deleters.join(", ")
        ));
    }
    let formats: Vec<&str> = contributions
        .iter()
        .filter(|(_, c)| !c.access_token.is_empty())
        .map(|(f, _)| f.as_str())
        .collect();
    if formats.len() > 1 || contributions.values().any(|c| c.access_token.len() > 1) {
        problems.push(format!(
            "a server's access tokens have one format, and it is contributed more than once: {}",
            formats.join(", ")
        ));
    }
    let subjects: Vec<&str> = contributions
        .iter()
        .filter(|(_, c)| !c.subject.is_empty())
        .map(|(f, _)| f.as_str())
        .collect();
    if subjects.len() > 1 || contributions.values().any(|c| c.subject.len() > 1) {
        problems.push(format!(
            "a server's tokens have one kind of subject, and it is contributed more than once: {}",
            subjects.join(", ")
        ));
    }
    // **An account-id subject with a SAML party that wants an address from it.** With that subject
    // the NameID is the account's id, which suits a party that wants an opaque id. It is wrong for
    // one that names the person by an address made from the subject: `subject-domain` would make it
    // `<uuid>@domain`, and `IDPEmail` would be the uuid. Those two are refused; any other party is
    // allowed.
    let account_id = contributions
        .values()
        .any(|c| c.subject.iter().any(|x| x.value == SubjectValue::AccountId));
    if account_id {
        for (from, c) in contributions {
            for sp in &c.saml_service_provider {
                if sp.subject_domain.is_some()
                    || sp.confirmed_address.is_some()
                    || sp.nameid_domain.is_some()
                    || sp.attributes.iter().any(|a| a == "IDPEmail")
                {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` names the person by an address built \
                         from the subject (`subject-domain` or `IDPEmail`), and this server's \
                         subject is the account id, so that address would be `<uuid>@…`",
                        sp.id
                    ));
                }
            }
        }
    }
    // **One floor per server**: two systems setting the least a login demands have no merge.
    let floored: Vec<&str> = contributions
        .iter()
        .filter(|(_, c)| !c.sign_in_floor.is_empty())
        .map(|(f, _)| f.as_str())
        .collect();
    if floored.len() > 1 || contributions.values().any(|c| c.sign_in_floor.len() > 1) {
        problems.push(format!(
            "a server has one sign-in floor, and it is contributed more than once: {}",
            floored.join(", ")
        ));
    }
    // **A page has one logo**, so two systems branding one server is a mistake with no
    // sensible merge. Refused by name rather than resolved by ordering, which would make
    // whose brand appears depend on contributor order and look like a rendering bug.
    let branders: Vec<&str> = contributions
        .iter()
        .filter(|(_, c)| !c.brand.is_empty())
        .map(|(f, _)| f.as_str())
        .collect();
    if branders.len() > 1 {
        problems.push(format!(
            "a server wears one brand, and {} contribute one: {}",
            branders.len(),
            branders.join(", ")
        ));
    }
    if let Some((from, c)) = contributions.iter().find(|(_, c)| c.brand.len() > 1) {
        problems.push(format!(
            "`{from}` contributes {} brands; a server wears one",
            c.brand.len()
        ));
    }
    // **One account shape per server**, for the same reason as one brand: two systems that disagree
    // about whether a username is an address can't be merged.
    let shapers: Vec<&str> = contributions
        .iter()
        .filter(|(_, c)| !c.registration.is_empty())
        .map(|(f, _)| f.as_str())
        .collect();
    if shapers.len() > 1 {
        problems.push(format!(
            "a server has one account shape, and {} contribute one: {}",
            shapers.len(),
            shapers.join(", ")
        ));
    }
    if let Some((from, _)) = contributions.iter().find(|(_, c)| {
        c.registration
            .iter()
            .any(|r| r.usernames_are_local_parts && r.usernames_are_upn_local_parts)
    }) {
        problems.push(format!(
            "`{from}`: a server's usernames follow one rule — `usernames-are-local-parts` or \
             `usernames-are-upn-local-parts`, not both"
        ));
    }
    if let Some((from, _)) = contributions.iter().find(|(_, c)| {
        c.registration
            .iter()
            .any(|r| r.username_is_email && r.usernames_are_upn_local_parts)
    }) {
        problems.push(format!(
            "`{from}`: usernames that are addresses cannot also be a UPN's local part — \
             `usernames-are-upn-local-parts` needs `username-is-email = false`"
        ));
    }
    if let Some((from, _)) = contributions.iter().find(|(_, c)| {
        c.registration
            .iter()
            .any(|r| r.username_is_email && r.usernames_are_local_parts)
    }) {
        problems.push(format!(
            "`{from}`: usernames that are addresses cannot also be an address's local part — \
             `usernames-are-local-parts` needs `username-is-email = false`"
        ));
    }
    if let Some((from, c)) = contributions.iter().find(|(_, c)| c.registration.len() > 1) {
        problems.push(format!(
            "`{from}` contributes {} registration shapes; a server has one",
            c.registration.len()
        ));
    }
    // **One sender per server**: a server's mail comes from one address, at the one domain its
    // relay account signs for, and two systems claiming it have no merge.
    let senders: Vec<&str> = contributions
        .iter()
        .filter(|(_, c)| !c.email.is_empty())
        .map(|(f, _)| f.as_str())
        .collect();
    if senders.len() > 1 {
        problems.push(format!(
            "a server's mail has one sender, and {} contribute one: {}",
            senders.len(),
            senders.join(", ")
        ));
    }
    if let Some((from, c)) = contributions.iter().find(|(_, c)| c.email.len() > 1) {
        problems.push(format!(
            "`{from}` contributes {} email senders; a server has one",
            c.email.len()
        ));
    }
    let mut seen: BTreeMap<(&str, &str), &str> = BTreeMap::new();
    // Keyed by door as well: Entra is one party with one entity id, answered at two doors.
    let mut seen_sp: BTreeMap<(Option<&str>, Option<&str>, &str), &str> = BTreeMap::new();
    for (from, c) in contributions {
        let claim = |kind: &'static str, id: &'_ str, problems: &mut Vec<String>| {
            let valid = if kind == "scope" {
                is_scope_id(id)
            } else {
                is_id(id)
            };
            if !valid {
                problems.push(format!(
                    "`{from}`: {kind} id `{id}` is not lower-case letters, digits and `-`"
                ));
            }
            if base.contains(&format!("<id>{id}</id>")) {
                problems.push(format!(
                    "`{from}`: {kind} `{id}` is already declared in the provider's own \
                     configuration"
                ));
            }
            if let Some(other) = seen.get(&(kind, id)) {
                problems.push(format!(
                    "`{from}`: {kind} `{id}` is contributed by `{other}` too"
                ));
            }
        };
        let own_clients: BTreeSet<&str> = c.oauth_client.iter().map(|x| x.id.as_str()).collect();
        let own_keys: BTreeSet<&str> = c.encryption_key.iter().map(|x| x.id.as_str()).collect();

        for cl in &c.oauth_client {
            claim("client", &cl.id, &mut problems);
            if cl.sign_in.is_some() && cl.upstream_oidc.is_some() {
                problems.push(format!(
                    "`{from}`: client `{}` names both `sign-in` and `upstream-oidc`; name one",
                    cl.id
                ));
            }
            match (&cl.sign_in, &cl.upstream_oidc) {
                (Some(ClientSignIn::Upstream(up)), _) | (_, Some(up)) => {
                    if !contributions
                        .values()
                        .any(|c| c.upstream_oidc.iter().any(|u| u.id == *up))
                    {
                        problems.push(format!(
                            "`{from}`: client `{}` signs in with `{up}`, which is neither \
                             `password`, `password-and-authenticator-app` nor a contributed \
                             `upstream-oidc` authenticator",
                            cl.id
                        ));
                    }
                }
                (local, None) => {
                    let local = match local {
                        Some(ClientSignIn::Local(s)) => Some(*s),
                        None => None,
                        Some(ClientSignIn::Upstream(_)) => unreachable!(),
                    };
                    if let (Some(own), Some(least)) = (local, floor)
                        && own < least
                    {
                        problems.push(format!(
                            "`{from}`: client `{}` signs in with `{}`, below this server's floor `{}`",
                            cl.id,
                            own.name(),
                            least.name()
                        ));
                    }
                    let pinned = SignIn::effective(local, floor).authenticator();
                    if !base.contains(&format!("<id>{pinned}</id>")) {
                        problems.push(format!(
                            "`{from}`: client `{}` signs in with authenticator `{pinned}`, which the \
                             provider's configuration does not declare",
                            cl.id
                        ));
                    }
                }
            }
            let public = cl.authentication == Authentication::None;
            if public && !cl.proof_key.as_ref().is_some_and(|p| p.required) {
                problems.push(format!(
                    "`{from}`: client `{}` authenticates with nothing, so it must require a \
                     proof key — a public client without one is a code anyone who sees it \
                     can redeem",
                    cl.id
                ));
            }
            if cl.authentication == Authentication::PublicKey {
                match cl.public_key_jwk.as_deref() {
                    None => problems.push(format!(
                        "`{from}`: client `{}` authenticates with `public-key`, so it must carry \
                         `public-key-jwk`",
                        cl.id
                    )),
                    Some(jwk) => {
                        if let Err(why) = check_public_jwk(jwk) {
                            problems.push(format!(
                                "`{from}`: client `{}` `public-key-jwk` {why}",
                                cl.id
                            ));
                        }
                    }
                }
            } else if cl.public_key_jwk.is_some() {
                problems.push(format!(
                    "`{from}`: client `{}` carries `public-key-jwk` but does not authenticate \
                     with `public-key`",
                    cl.id
                ));
            }
            if cl.capabilities.is_empty() {
                problems.push(format!(
                    "`{from}`: client `{}` names no capability, so it can use no flow",
                    cl.id
                ));
            }
            // **Only a mapper this renderer can resolve**: `default` (the server's own) or
            // `sign-access` (derived). Any other name is a leafref Curity would reject at boot, so
            // it is refused here, by contributor, rather than discovered at deploy.
            if let Some(m) = &cl.claims_mapper
                && m != "default"
                && m != SIGN_ACCESS
            {
                problems.push(format!(
                    "`{from}`: client `{}` names claims-mapper `{m}`, and this renderer provides \
                     only `default` and `{SIGN_ACCESS}` (the default plus `name` in the access token)",
                    cl.id
                ));
            }
        }
        for h in &c.token_handler {
            claim("application", &h.id, &mut problems);
            // **A module's token handler reaches only what that module contributed.** Naming
            // another's client or key would be using a credential across the boundary the
            // module surface draws.
            match c.oauth_client.iter().find(|x| x.id == h.internal_client) {
                None => problems.push(format!(
                    "`{from}`: token handler `{}` names internal client `{}`, which `{from}` \
                     does not contribute (it contributes: {})",
                    h.id,
                    h.internal_client,
                    list(&own_clients)
                )),
                Some(cl) => {
                    if cl.authentication != Authentication::Secret {
                        problems.push(format!(
                            "`{from}`: token handler `{}`'s internal client `{}` must \
                             authenticate with a secret",
                            h.id, cl.id
                        ));
                    }
                    // Curity refuses this when it starts; saying so here names the contributor as
                    // well.
                    if cl.redirect_uris.len() != 1 {
                        problems.push(format!(
                            "`{from}`: token handler `{}`'s internal client `{}` has {} \
                             redirect uris, and a token handler's client must have exactly one",
                            h.id,
                            cl.id,
                            cl.redirect_uris.len()
                        ));
                    }
                }
            }
            if !own_keys.contains(h.proxy_keystore.as_str()) {
                problems.push(format!(
                    "`{from}`: token handler `{}` names keystore `{}`, which `{from}` does not \
                     contribute (it contributes: {})",
                    h.id,
                    h.proxy_keystore,
                    list(&own_keys)
                ));
            }
        }
        for sc in &c.scope {
            claim("scope", &sc.id, &mut problems);
        }
        for u in &c.upstream_oidc {
            claim("upstream authenticator", &u.id, &mut problems);
            if !u
                .configuration_url
                .ends_with("/.well-known/openid-configuration")
            {
                problems.push(format!(
                    "`{from}`: upstream authenticator `{}` discovery url must end \
                     `/.well-known/openid-configuration`, as Curity requires",
                    u.id
                ));
            }
            if !(64..=512).contains(&u.client_secret_length) {
                problems.push(format!(
                    "`{from}`: upstream authenticator `{}` has a {}-character secret; an HS512 \
                     client assertion needs a key of 64 to 512 characters (512 to 4096 bits)",
                    u.id, u.client_secret_length
                ));
            }
            if !u.scopes.is_empty() && !u.scopes.iter().any(|s| s == "openid") {
                problems.push(format!(
                    "`{from}`: upstream authenticator `{}` requests scopes without `openid`, which \
                     OpenID Connect requires",
                    u.id
                ));
            }
        }
        if c.registration.iter().any(|r| !r.self_registration)
            && floor.is_some_and(|least| least > SignIn::Password)
        {
            problems.push(format!(
                "`{from}`: self-registration off beside a sign-in floor: enrolling an authenticator \
                 registers through the account manager's `enable-registration`, which this would remove"
            ));
        }
        for ac in &c.account_claim {
            let ok = |n: &str| {
                !n.is_empty() && n.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            };
            let attribute = ac.attribute.as_deref().unwrap_or(&ac.name);
            if !ok(&ac.name) || !ok(attribute) {
                problems.push(format!(
                    "`{from}`: account claim `{}` (attribute `{attribute}`) is not letters, digits and `_`",
                    ac.name
                ));
            }
            if base.contains(&format!("<name>{}</name>", ac.name)) {
                problems.push(format!(
                    "`{from}`: account claim `{}` is already a claim of the provider's own configuration",
                    ac.name
                ));
            }
            if !contributions
                .values()
                .any(|c| c.scope.iter().any(|sc| sc.id == ac.scope))
            {
                problems.push(format!(
                    "`{from}`: account claim `{}` names scope `{}`, which no contribution declares",
                    ac.name, ac.scope
                ));
            }
            if contributions
                .values()
                .any(|c| c.subject.iter().any(|x| x.value == SubjectValue::AccountId))
            {
                problems.push(format!(
                    "`{from}`: account claim `{}` beside an account-id subject: that server's claims \
                     come from a script that passes only the standard fields",
                    ac.name
                ));
            }
        }
        for sp in &c.saml_service_provider {
            // An entity id is a URI, not an id, so it has a check of its own.
            if sp.id.is_empty() || sp.id.chars().any(char::is_whitespace) {
                problems.push(format!(
                    "`{from}`: SAML service provider `{}` is not a URI without whitespace",
                    sp.id
                ));
            }
            if base.contains(&format!("<id>{}</id>", sp.id)) {
                problems.push(format!(
                    "`{from}`: SAML service provider `{}` is already declared in the provider's \
                     own configuration",
                    sp.id
                ));
            }
            let is_domain = |d: &str| {
                let label = |s: &str| {
                    !s.is_empty()
                        && !s.starts_with('-')
                        && !s.ends_with('-')
                        && s.chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                };
                d.contains('.') && d.split('.').all(label)
            };
            if let Some(d) = &sp.confirmed_address {
                if !is_domain(d) {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` asks for confirmed addresses in `{d}`, \
                         which is not a lowercase domain name",
                        sp.id
                    ));
                }
                if sp.subject_domain.is_some() {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` names both `subject-domain` and \
                         `confirmed-address`: a confirmed-address door asserts the confirmed \
                         address, never one built from the username",
                        sp.id
                    ));
                }
                if SignIn::effective(sp.sign_in, floor) != SignIn::PasswordAndAuthenticatorApp {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` has a confirmed-address door, whose \
                         login is built from `html-mfa`: it must sign in with \
                         `password-and-authenticator-app`",
                        sp.id
                    ));
                }
            }
            if let Some(d) = &sp.nameid_domain {
                if !is_domain(d) {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` qualifies the NameID with `{d}`, \
                         which is not a lowercase domain name",
                        sp.id
                    ));
                }
                if sp.subject_domain.is_some() {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` names both `subject-domain` and \
                         `nameid-domain`: a qualified-NameID door already qualifies the subject \
                         for both the NameID and `IDPEmail`",
                        sp.id
                    ));
                }
                if sp.confirmed_address.is_some() {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` names both `confirmed-address` and \
                         `nameid-domain`: a door either checks a confirmed address or qualifies \
                         the login subject, never both",
                        sp.id
                    ));
                }
                if contributions
                    .values()
                    .flat_map(|c| &c.saml_service_provider)
                    .any(|other| other.confirmed_address.as_deref() == Some(d.as_str()))
                {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` asks for a qualified-NameID door at \
                         `{d}`, which is already a confirmed-address door",
                        sp.id
                    ));
                }
            }
            if sp.https_issuer && sp.nameid_domain.is_none() {
                problems.push(format!(
                    "`{from}`: SAML service provider `{}` sets `https-issuer`, which is only \
                     supported on a `nameid-domain` door",
                    sp.id
                ));
            }
            if let Some(other) = seen_sp.insert(
                (
                    sp.confirmed_address.as_deref(),
                    sp.nameid_domain.as_deref(),
                    sp.id.as_str(),
                ),
                from.as_str(),
            ) {
                problems.push(format!(
                    "`{from}`: SAML service provider `{}` is contributed by `{other}` too",
                    sp.id
                ));
            }
            if !sp.assertion_consumer_service.starts_with("https://") {
                problems.push(format!(
                    "`{from}`: SAML service provider `{}` must take its response over https",
                    sp.id
                ));
            }
            for a in &sp.attributes {
                if !base.contains(&format!("<name>{}</name>", escape(a))) {
                    problems.push(format!(
                        "`{from}`: SAML service provider `{}` asks for attribute `{a}`, which the \
                         provider's configuration does not declare",
                        sp.id
                    ));
                }
            }
            if let (Some(own), Some(least)) = (sp.sign_in, floor)
                && own < least
            {
                problems.push(format!(
                    "`{from}`: SAML service provider `{}` signs in with `{}`, below this \
                     server's floor `{}`",
                    sp.id,
                    own.name(),
                    least.name()
                ));
            }
            let pinned = SignIn::effective(sp.sign_in, floor).authenticator();
            if !base.contains(&format!("<id>{pinned}</id>")) {
                problems.push(format!(
                    "`{from}`: SAML service provider `{}` signs in with authenticator `{pinned}`, \
                     which the provider's configuration does not declare",
                    sp.id
                ));
            }
        }
        for k in &c.encryption_key {
            claim("encryption key", &k.id, &mut problems);
            if !is_id(&k.site) {
                problems.push(format!(
                    "`{from}`: encryption key `{}` names site `{}`, which is not an id",
                    k.id, k.site
                ));
            }
        }
        for cl in &c.oauth_client {
            seen.insert(("client", cl.id.as_str()), from);
        }
        for h in &c.token_handler {
            seen.insert(("application", h.id.as_str()), from);
        }
        for k in &c.encryption_key {
            seen.insert(("encryption key", k.id.as_str()), from);
        }
        for sc in &c.scope {
            seen.insert(("scope", sc.id.as_str()), from);
        }
        for u in &c.upstream_oidc {
            seen.insert(("upstream authenticator", u.id.as_str()), from);
        }
    }
    // **One default logout target, and only where the base names none.**
    let claims: Vec<&String> = contributions
        .iter()
        .filter(|(_, c)| c.authentication_redirect.iter().any(|r| r.default_logout))
        .map(|(from, _)| from)
        .collect();
    if claims.len() > 1 {
        problems.push(format!(
            "the default logout target is one value and {} claim it — {}",
            claims.len(),
            claims
                .iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !claims.is_empty() && base.contains("<logout-redirect-url>") {
        problems.push(
            "a contributor claims the default logout target and the provider's own \
             configuration already names one"
                .to_string(),
        );
    }
    for (from, c) in contributions {
        for r in &c.authentication_redirect {
            if r.origin.contains('*') || r.origin.ends_with('/') {
                problems.push(format!(
                    "`{from}`: an authentication redirect is an origin, without a trailing \
                     `/` or a wildcard — the whitelist writes both forms itself"
                ));
            }
        }
    }
    // Every party sharing a `nameid-domain` door must agree on `https-issuer`.
    let mut door_https_issuer: BTreeMap<&str, (bool, &str, &str)> = BTreeMap::new();
    for (from, c) in contributions {
        for sp in &c.saml_service_provider {
            if let Some(d) = &sp.nameid_domain {
                if let Some(&(prev, prev_from, prev_id)) = door_https_issuer.get(d.as_str()) {
                    if prev != sp.https_issuer {
                        problems.push(format!(
                            "`{from}`: SAML service provider `{}` sets `https-issuer = {}` on \
                             `nameid-domain` door `{d}`, disagreeing with `{prev_from}`'s `{prev_id}` \
                             (`https-issuer = {prev}`)",
                            sp.id, sp.https_issuer
                        ));
                    }
                } else {
                    door_https_issuer
                        .insert(d.as_str(), (sp.https_issuer, from.as_str(), sp.id.as_str()));
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_scope_id(s: &str) -> bool {
    !s.is_empty() && s.split(':').all(is_id)
}

fn check_public_jwk(raw: &str) -> Result<(), &'static str> {
    let trimmed = raw.trim();
    let Some(body) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Err("is not a JSON object");
    };
    let mut members: BTreeMap<String, String> = BTreeMap::new();
    let mut chars = body.chars().peekable();
    let skip_ws = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| {
        while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            chars.next();
        }
    };
    let read_str = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| -> Option<String> {
        if chars.next()? != '"' {
            return None;
        }
        let mut out = String::new();
        loop {
            match chars.next()? {
                '"' => return Some(out),
                '\\' => out.push(chars.next()?),
                c => out.push(c),
            }
        }
    };
    loop {
        skip_ws(&mut chars);
        if chars.peek().is_none() {
            break;
        }
        let Some(key) = read_str(&mut chars) else {
            return Err("is not a valid JWK JSON object");
        };
        skip_ws(&mut chars);
        if chars.next() != Some(':') {
            return Err("is not a valid JWK JSON object");
        }
        skip_ws(&mut chars);
        let val = if chars.peek() == Some(&'"') {
            let Some(v) = read_str(&mut chars) else {
                return Err("is not a valid JWK JSON object");
            };
            v
        } else {
            let mut v = String::new();
            let mut depth = 0usize;
            while let Some(&c) = chars.peek() {
                if c == ',' && depth == 0 {
                    break;
                }
                if c == '[' || c == '{' {
                    depth += 1;
                } else if c == ']' || c == '}' {
                    depth = depth.saturating_sub(1);
                }
                v.push(c);
                chars.next();
            }
            v.trim().to_string()
        };
        members.insert(key, val);
        skip_ws(&mut chars);
        match chars.peek() {
            None => break,
            Some(',') => {
                chars.next();
            }
            Some(_) => return Err("is not a valid JWK JSON object"),
        }
    }
    for secret_field in ["d", "p", "q", "dp", "dq", "qi", "oth"] {
        if members.contains_key(secret_field) {
            return Err(
                "contains private key material (`d`), and configuration holds only the public key",
            );
        }
    }
    match members.get("kty").map(String::as_str) {
        Some("oct") => Err("is a symmetric key (`kty = \"oct\"`), not an asymmetric public key"),
        Some("EC") => {
            if members.get("crv").is_none_or(String::is_empty)
                || members.get("x").is_none_or(String::is_empty)
                || members.get("y").is_none_or(String::is_empty)
            {
                return Err("is an EC key missing `crv`, `x` or `y`");
            }
            Ok(())
        }
        Some("RSA") => {
            if members.get("n").is_none_or(String::is_empty)
                || members.get("e").is_none_or(String::is_empty)
            {
                return Err("is an RSA key missing `n` or `e`");
            }
            Ok(())
        }
        Some("OKP") => {
            if members.get("crv").is_none_or(String::is_empty)
                || members.get("x").is_none_or(String::is_empty)
            {
                return Err("is an OKP key missing `crv` or `x`");
            }
            Ok(())
        }
        _ => Err("must name an asymmetric `kty` (`EC`, `RSA` or `OKP`)"),
    }
}

fn list(ids: &BTreeSet<&str>) -> String {
    if ids.is_empty() {
        "none".to_string()
    } else {
        ids.iter()
            .map(|i| format!("`{i}`"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A rendered reader meets each entry under the name of the component that asked for it,
/// which is the only place the consumer's name appears.
fn with_origin(from: &str, indent: usize, block: Vec<String>) -> Vec<String> {
    let mut out = vec![format!(
        "{}<!-- contributed by `{from}` -->",
        " ".repeat(indent)
    )];
    out.extend(block);
    out
}

fn open(i: usize, tag: &str) -> String {
    format!("{}<{tag}>", " ".repeat(i))
}

fn close(i: usize, tag: &str) -> String {
    format!("{}</{tag}>", " ".repeat(i))
}

fn leaf(i: usize, tag: &str, text: &str) -> String {
    format!("{}<{tag}>{}</{tag}>", " ".repeat(i), escape(text))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn client(c: &OauthClient, floor: Option<SignIn>, i: usize) -> Vec<String> {
    let mut o = vec![open(i, "client"), leaf(i + 2, "id", &c.id)];
    match c.authentication {
        // The id is checked to be `[a-z0-9-]`, so it is safe inside the reference.
        Authentication::Secret => o.push(format!(
            "{}<symmetric-key>$bt{{{{ secrets::mounts.clients.{} }}}}</symmetric-key>",
            " ".repeat(i + 2),
            c.id
        )),
        Authentication::PublicKey => {
            // `<asymmetric-key>` on `<client>` refers to a key under
            // `/facilities/crypto/signature-verification-keys` (Curity's `profile-oauth.yang`),
            // whereas `<jwks>` holds the client's own keys (`{"keys":[<jwk>]}`) base64-encoded.
            let jwks = format!(
                "{{\"keys\":[{}]}}",
                c.public_key_jwk.as_deref().unwrap_or_default().trim()
            );
            o.push(leaf(i + 2, "jwks", &b64_encode(jwks.as_bytes())));
        }
        Authentication::None => o.push(leaf(i + 2, "no-authentication", "true")),
    }
    for u in &c.redirect_uris {
        o.push(leaf(i + 2, "redirect-uris", u));
    }
    if let Some(p) = &c.proof_key {
        o.push(open(i + 2, "proof-key"));
        o.push(leaf(i + 4, "require-proof-key", &p.required.to_string()));
        for m in &p.disallowed_methods {
            o.push(leaf(i + 4, "disallowed-proof-key-challenge-methods", m));
        }
        o.push(close(i + 2, "proof-key"));
    }
    if let Some(t) = c.access_token_ttl {
        o.push(leaf(i + 2, "access-token-ttl", &t.to_string()));
    }
    if let Some(t) = c.refresh_token_ttl {
        o.push(leaf(i + 2, "refresh-token-ttl", &t.to_string()));
    }
    if let Some(a) = &c.audience {
        o.push(leaf(i + 2, "audience", a));
    }
    for s in &c.scopes {
        o.push(leaf(i + 2, "scope", s));
    }
    // After `scope` and before `user-authentication`, where the client schema wants it
    // (`profile-oauth.yang`). `check` has refused any name but `default` and `sign-access`.
    if let Some(m) = &c.claims_mapper {
        o.push(leaf(i + 2, "claims-mapper", m));
    }
    // **Every contributed client is pinned to the one authenticator its `sign-in` (or
    // `upstream-oidc`) names.** The authentication service holds `default-authenticator`,
    // `html-mfa` and `totp1`, and a client that names none is shown a choice of all of them, the
    // authenticator app alone included.
    let authenticator = match (&c.sign_in, &c.upstream_oidc) {
        (Some(ClientSignIn::Upstream(id)), _) | (_, Some(id)) => id.as_str(),
        (Some(ClientSignIn::Local(s)), None) => SignIn::effective(Some(*s), floor).authenticator(),
        (None, None) => SignIn::effective(None, floor).authenticator(),
    };
    o.push(open(i + 2, "user-authentication"));
    o.push(leaf(i + 4, "allowed-authenticators", authenticator));
    for u in &c.post_logout_redirect_uris {
        o.push(leaf(i + 4, "allowed-post-logout-redirect-uris", u));
    }
    o.push(close(i + 2, "user-authentication"));
    o.push(open(i + 2, "capabilities"));
    for cap in &c.capabilities {
        o.push(format!("{}<{}/>", " ".repeat(i + 4), cap.element()));
    }
    o.push(close(i + 2, "capabilities"));
    o.push(close(i, "client"));
    o
}

fn service_provider(sp: &SamlServiceProvider, floor: Option<SignIn>, i: usize) -> Vec<String> {
    let mut o = vec![
        open(i, "service-provider"),
        leaf(i + 2, "id", &sp.id),
        leaf(i + 2, "service-provider-name", &sp.name),
        open(i + 2, "assertion"),
        leaf(i + 4, "audience", &sp.id),
    ];
    if !sp.attributes.is_empty() {
        o.push(open(i + 4, "attributes"));
        for a in &sp.attributes {
            o.push(leaf(i + 6, "attribute", a));
        }
        o.push(close(i + 4, "attributes"));
    }
    o.push(close(i + 2, "assertion"));
    // Pinned like a client, and for the same reason: a party that names no authenticator is
    // shown a picker of all of them.
    o.push(open(i + 2, "user-authentication"));
    o.push(leaf(
        i + 4,
        "allowed-authenticators",
        SignIn::effective(sp.sign_in, floor).authenticator(),
    ));
    o.push(close(i + 2, "user-authentication"));
    o.push(open(i + 2, "request-bindings"));
    o.push(format!("{}<post/>", " ".repeat(i + 4)));
    o.push(close(i + 2, "request-bindings"));
    if let Some(f) = &sp.nameid_format {
        o.push(open(i + 2, "nameid"));
        o.push(leaf(i + 4, "format", f));
        o.push(close(i + 2, "nameid"));
    }
    o.push(open(i + 2, "assertion-consumer-service"));
    o.push(leaf(i + 4, "index", "0"));
    o.push(leaf(i + 4, "url", &sp.assertion_consumer_service));
    o.push(leaf(
        i + 4,
        "protocol-binding",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
    ));
    o.push(close(i + 2, "assertion-consumer-service"));
    o.push(close(i, "service-provider"));
    o
}

/// **One upstream OIDC authenticator**, in the schema's own order (configuration-url, client-id,
/// how the client proves itself, scope). The client proves itself with `symmetrically-signed-jwt`:
/// `client_secret_jwt` signed HS512, with the key `upstream_signing_key` declares.
fn upstream_authenticator(u: &UpstreamOidc, i: usize) -> Vec<String> {
    let scope = if u.scopes.is_empty() {
        "openid".to_string()
    } else {
        u.scopes.join(" ")
    };
    vec![
        open(i, "authenticator"),
        leaf(i + 2, "id", &u.id),
        leaf(i + 2, "description", "Upstream OpenID Connect sign-in"),
        format!(
            "{}<oidc xmlns=\"https://curity.se/ns/conf/authenticators/oidc\">",
            " ".repeat(i + 2)
        ),
        leaf(i + 4, "configuration-url", &u.configuration_url),
        leaf(i + 4, "client-id", &u.client_id),
        open(i + 4, "symmetrically-signed-jwt"),
        leaf(i + 6, "signing-key", &upstream_key_id(u)),
        leaf(i + 6, "signature-algorithm", "HS512"),
        close(i + 4, "symmetrically-signed-jwt"),
        leaf(i + 4, "scope", &scope),
        close(i + 2, "oidc"),
        close(i, "authenticator"),
    ]
}

fn upstream_key_id(u: &UpstreamOidc) -> String {
    format!("upstream-{}", u.id)
}

/// **The signing key an upstream authenticator's client assertion is signed with**: the shared
/// secret, as the keystore the `upstream` mount holds under the authenticator's id, and its size
/// in bits from the contribution.
fn upstream_signing_key(u: &UpstreamOidc, i: usize) -> Vec<String> {
    vec![
        open(i, "signing-key"),
        leaf(i + 2, "id", &upstream_key_id(u)),
        leaf(
            i + 2,
            "size",
            &(u32::from(u.client_secret_length) * 8).to_string(),
        ),
        // The id is checked `[a-z0-9-]`, so it is safe inside the reference.
        format!(
            "{}<keystore>$bt{{{{ secrets::mounts.upstream.{} }}}}</keystore>",
            " ".repeat(i + 2),
            u.id
        ),
        leaf(i + 2, "type", "symmetric"),
        close(i, "signing-key"),
    ]
}

fn handler(h: &TokenHandler, i: usize) -> Vec<String> {
    vec![
        open(i, "application"),
        leaf(i + 2, "id", &h.id),
        format!(
            "{}<token-handler xmlns=\"https://curity.se/ns/conf/apps/tokenhandler\">",
            " ".repeat(i + 2)
        ),
        leaf(i + 4, "single-page-application-base-url", &h.spa_base_url),
        open(i + 4, "internal-client"),
        leaf(i + 6, "client-id", &h.internal_client),
        close(i + 4, "internal-client"),
        open(i + 4, "proxy-keystore"),
        leaf(i + 6, "id", &h.proxy_keystore),
        close(i + 4, "proxy-keystore"),
        leaf(i + 4, "proxy-type", &h.proxy_type),
        close(i + 2, "token-handler"),
        close(i, "application"),
    ]
}

fn key(k: &EncryptionKey, i: usize) -> Vec<String> {
    // The site is checked to be an id, so it is safe inside the reference.
    let keystore = format!("$bt{{{{ secrets::mounts.cookies.{}-public-key }}}}", k.site);
    vec![
        open(i, "encryption-key"),
        leaf(i + 2, "id", &k.id),
        leaf(i + 2, "curve-name", &k.curve),
        leaf(i + 2, "keystore", &keystore),
        leaf(i + 2, "type", "elliptic-curve"),
        close(i, "encryption-key"),
    ]
}

fn yes() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "\
<config>
  <redirect-url-whitelist>
  </redirect-url-whitelist>
  <applications>
    <application>
      <id>token-handler</id>
    </application>
  </applications>
  <config-backed>
  </config-backed>
  <encryption-keys>
  </encryption-keys>
  <signing-keys>
  </signing-keys>
  <authenticators>
    <authenticator>
      <id>default-authenticator</id>
    </authenticator>
    <authenticator>
      <id>html-mfa</id>
    </authenticator>
  </authenticators>
</config>";

    fn parse(t: &str) -> BTreeMap<String, Contribution> {
        toml::from_str(t).expect("parses")
    }

    const GATEWAY: &str = r#"
[gateway-proxy]
oauth-client = [{ id = "web", authentication = "secret", redirect-uris = ["http://p/"], capabilities = ["code"] }]
token-handler = [{ id = "th-web", spa-base-url = "http://p", internal-client = "web", proxy-keystore = "k", proxy-type = "kong" }]
encryption-key = [{ id = "k", curve = "P-256", site = "web" }]
"#;

    /// A contributor whose people sign in with an authenticator app.
    const ASKS_FOR_THE_APP: &str = r#"
[staff-pages]
oauth-client = [{ id = "staff", authentication = "secret", redirect-uris = ["http://s/"], capabilities = ["code"], sign-in = "password-and-authenticator-app" }]
"#;

    /// A contributor that asks for every part that `only_what_is_asked_for` would take out.
    const ASKS_FOR_ALL: &str = r#"
[staff-pages]
oauth-client = [{ id = "staff", authentication = "secret", redirect-uris = ["http://s/"], capabilities = ["code"], sign-in = "password-and-authenticator-app", scopes = ["openid", "admin", "user_management_admin"] }]
saml-service-provider = [{ id = "https://sp.example", name = "Example", assertion-consumer-service = "https://sp.example/acs", sign-in = "password-and-authenticator-app" }]
"#;

    /// These contributions, beside a contributor that asks for every part.
    fn parse_asking(t: &str) -> BTreeMap<String, Contribution> {
        parse(&format!("{t}{ASKS_FOR_ALL}"))
    }

    #[test]
    fn each_construct_lands_in_its_parent_and_the_base_is_kept() {
        let out = render(BASE, &parse(&format!("{GATEWAY}{ASKS_FOR_THE_APP}"))).expect("renders");
        let apps = out.find("<id>th-web</id>").unwrap();
        assert!(apps < out.find("</applications>").unwrap());
        assert!(out.find("<id>web</id>").unwrap() > out.find("<config-backed>").unwrap());
        assert!(out.find("<curve-name>").unwrap() > out.find("<encryption-keys>").unwrap());
        assert!(out.contains("$bt{{ secrets::mounts.clients.web }}"));
        assert!(
            out.contains("<keystore>$bt{{ secrets::mounts.cookies.web-public-key }}</keystore>")
        );
        for line in BASE.lines() {
            assert!(out.contains(line), "base line lost: {line}");
        }
        // A base nobody hands off from carries no upstream authenticator and demands no secret.
        assert!(!out.contains("mounts.upstream"));
        assert!(!out.contains("authenticators/oidc"));
    }

    #[test]
    fn an_upstream_oidc_provider_becomes_an_authenticator_with_a_mounted_secret() {
        // The id opens on a digit on purpose: a Curity authenticator id and the name of a mounted
        // secret both allow it, unlike a platform id. It goes unchanged into the reference to the
        // secret below.
        let t = r#"
[shop]
upstream-oidc = [{ id = "3rd-party", configuration-url = "https://id.acme.example/oauth/v2/oauth-anonymous/.well-known/openid-configuration", client-id = "shop", client-secret-length = 64, scopes = ["openid", "profile"] }]
"#;
        let out = render(BASE, &parse(t)).expect("renders");
        // Declared inside the authenticators block, before it closes.
        let id = out
            .find("<id>3rd-party</id>")
            .expect("the authenticator is declared");
        assert!(id < out.find("</authenticators>").unwrap());
        assert!(out.contains("<oidc xmlns=\"https://curity.se/ns/conf/authenticators/oidc\">"));
        assert!(out.contains(
            "<configuration-url>https://id.acme.example/oauth/v2/oauth-anonymous/.well-known/openid-configuration</configuration-url>"
        ));
        assert!(out.contains("<client-id>shop</client-id>"));
        // The secret signs an HS512 client assertion and is never sent: no `client-secret`.
        assert!(!out.contains("<client-secret>"));
        assert!(out.contains("<signing-key>upstream-3rd-party</signing-key>"));
        assert!(out.contains("<signature-algorithm>HS512</signature-algorithm>"));
        // The key is this component's own, under the `upstream` mount by the authenticator's id,
        // and declared among the signing keys with eight bits a character.
        let key = out
            .find("<id>upstream-3rd-party</id>")
            .expect("the signing key is declared");
        assert!(out.find("<signing-keys>").unwrap() < key);
        assert!(key < out.find("</signing-keys>").unwrap());
        assert!(out.contains("<keystore>$bt{{ secrets::mounts.upstream.3rd-party }}</keystore>"));
        assert!(out.contains("<size>512</size>"));
        assert!(out.contains("<type>symmetric</type>"));
        assert!(out.contains("<scope>openid profile</scope>"));
        // The subject transforms attach to password forms only, so this authenticator carries no
        // account lookup and no subject rewrite — the provider's `sub` is left to come through.
        let block_end = out[id..].find("</authenticator>").unwrap() + id;
        let block = &out[id..block_end];
        assert!(
            !block.contains("lookup-account"),
            "no account lookup on the hand-off path: {block}"
        );
        assert!(
            !block.contains("subject-to-"),
            "no subject transform on the hand-off path: {block}"
        );
    }

    #[test]
    fn an_empty_scope_list_renders_openid_alone() {
        let t = r#"
[s]
upstream-oidc = [{ id = "up", configuration-url = "https://p/.well-known/openid-configuration", client-id = "c", client-secret-length = 64 }]
"#;
        let out = render(BASE, &parse(t)).expect("renders");
        assert!(out.contains("<scope>openid</scope>"));
    }

    #[test]
    fn an_upstream_authenticator_is_checked() {
        // A discovery url that is not one.
        let t = r#"
[s]
upstream-oidc = [{ id = "up", configuration-url = "https://id.acme.example/", client-id = "c", client-secret-length = 64 }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("openid-configuration"), "{e}");

        // An id already held by a base authenticator.
        let t = r#"
[s]
upstream-oidc = [{ id = "html-mfa", configuration-url = "https://p/.well-known/openid-configuration", client-id = "c", client-secret-length = 64 }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("already declared"), "{e}");

        // Scopes that leave out `openid`.
        let t = r#"
[s]
upstream-oidc = [{ id = "up", configuration-url = "https://p/.well-known/openid-configuration", client-id = "c", client-secret-length = 64, scopes = ["profile"] }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("without `openid`"), "{e}");

        // A secret too short for HS512, or too long for a key.
        for n in [32, 513] {
            let t = format!(
                "[s]\nupstream-oidc = [{{ id = \"up\", configuration-url = \"https://p/.well-known/openid-configuration\", client-id = \"c\", client-secret-length = {n} }}]\n"
            );
            let e = render(BASE, &parse(&t)).unwrap_err();
            assert!(e.contains("64 to 512 characters"), "{e}");
        }

        // One id contributed twice.
        let t = r#"
[a]
upstream-oidc = [{ id = "dup", configuration-url = "https://p/.well-known/openid-configuration", client-id = "c", client-secret-length = 64 }]
[b]
upstream-oidc = [{ id = "dup", configuration-url = "https://p/.well-known/openid-configuration", client-id = "c", client-secret-length = 64 }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("contributed by"), "{e}");
    }

    #[test]
    fn every_client_is_pinned_to_the_password_form() {
        let out = render(BASE, &parse(GATEWAY)).expect("renders");
        let web = out.find("<id>web</id>").unwrap();
        let pin = out[web..]
            .find("<allowed-authenticators>default-authenticator</allowed-authenticators>");
        let end = out[web..].find("</client>").unwrap();
        assert!(
            pin.is_some_and(|p| p < end),
            "client `web` is not pinned:\n{out}"
        );
    }

    #[test]
    fn a_client_that_asks_for_an_authenticator_app_is_pinned_to_html_mfa() {
        let t = r#"
[acme-gateway]
oauth-client = [{ id = "web", authentication = "secret", redirect-uris = ["http://p/"], capabilities = ["code"], sign-in = "password-and-authenticator-app" }]
"#;
        let out = render(BASE, &parse(t)).expect("renders");
        let web = out.find("<id>web</id>").unwrap();
        let end = out[web..].find("</client>").unwrap();
        assert!(
            out[web..web + end]
                .contains("<allowed-authenticators>html-mfa</allowed-authenticators>"),
            "{out}"
        );
        assert!(!out[web..web + end].contains("default-authenticator"));
    }

    /// **A server's floor reaches every login that did not choose**, so a client somebody
    /// forgot to mark is not the way round a required second factor.
    #[test]
    fn a_sign_in_floor_pins_every_client_that_names_none() {
        let t = format!(
            "{GATEWAY}\n[shop]\nsign-in-floor = [{{ sign-in = \"password-and-authenticator-app\" }}]\n"
        );
        let out = render(BASE, &parse(&t)).expect("renders");
        let web = out.find("<id>web</id>").unwrap();
        let end = out[web..].find("</client>").unwrap();
        assert!(
            out[web..web + end]
                .contains("<allowed-authenticators>html-mfa</allowed-authenticators>"),
            "{out}"
        );
        assert!(
            !out.contains("<allowed-authenticators>default-authenticator</allowed-authenticators>"),
            "{out}"
        );
    }

    fn shipped_base() -> String {
        std::fs::read_to_string(format!(
            "{}/../../../../components/curity/file-config/main/config.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the base ships with the module")
    }

    const ACCOUNT_ID: &str = "[shop]\nsubject = [{ value = \"account-id\" }]\n";

    /// **The account id as subject**: both actions declared once, both chained last into every
    /// password form's login, the claims provider replaced under its own id, `email` no longer
    /// transformed from the SCIM list, and both procedures in one `<procedures>`.
    #[test]
    fn an_account_id_subject_rewires_login_and_claims() {
        let out = render(&shipped_base(), &parse_asking(ACCOUNT_ID)).expect("renders");
        assert_eq!(
            out.matches("<id>subject-lookup</id>").count(),
            1,
            "one action"
        );
        assert_eq!(
            out.matches("<id>subject-to-account-id</id>").count(),
            2,
            "an action and its procedure"
        );
        assert_eq!(
            out.matches("<login>subject-lookup</login>").count(),
            2,
            "both password forms"
        );
        assert_eq!(
            out.matches("<login>subject-to-account-id</login>").count(),
            2
        );
        let mfa = out.find("<id>html-mfa</id>").unwrap();
        let chain = &out[mfa..mfa + out[mfa..].find("</authenticator>").unwrap()];
        let (r, l, s) = (
            chain.find("require-mfa").unwrap(),
            chain.find("subject-lookup").unwrap(),
            chain.find("subject-to-account-id").unwrap(),
        );
        assert!(
            r < l && l < s,
            "require-mfa first, then lookup, then the swap: {chain}"
        );
        assert!(out.contains("<script-claims-provider xmlns=\"https://curity.se/ns/ext-conf/script-claims-provider\">"));
        assert!(
            !out.contains("<account-manager-claims-provider "),
            "replaced, not added beside"
        );
        assert!(!out.contains("<input-attribute-names>emails</input-attribute-names>"));
        assert!(
            out.contains("<input-attribute-names>roles</input-attribute-names>"),
            "roles still transformed"
        );
        assert!(
            !out.contains("<input-attribute-names>name</input-attribute-names>"),
            "given_name and family_name take the script's strings, not name.givenName off a string"
        );
        assert_eq!(out.matches("<procedures>").count(), 1);
    }

    /// **JWT access tokens where a system asks**: the switch lands in the token service's
    /// default issuer right after its signing settings, once; absent or `opaque` leaves the
    /// base alone; two contributors are refused.
    #[test]
    fn a_server_can_issue_its_access_tokens_as_jwts() {
        let base = shipped_base();
        let out = render(
            &base,
            &parse("[shop]\naccess-token = [{ format = \"jwt\" }]\n"),
        )
        .expect("renders");
        assert_eq!(out.matches("<access-token-as-jwt/>").count(), 1);
        let service = out.find("<id>token-service</id>").unwrap();
        let at = out.find("<access-token-as-jwt/>").unwrap();
        let settings = out[..at].rfind("</jwt-issuer-settings>").unwrap();
        assert!(
            service < settings
                && out[settings..at]
                    .trim_start()
                    .starts_with("</jwt-issuer-settings>"),
            "after the signing settings"
        );
        assert!(
            !out[service..at].contains("<id>user-management</id>"),
            "in the token service, not another profile"
        );
        assert_eq!(
            render(&base, &parse("")).unwrap(),
            render(
                &base,
                &parse("[x]\naccess-token = [{ format = \"opaque\" }]\n")
            )
            .unwrap()
        );
        let e = render(&base, &parse("[a]\naccess-token = [{ format = \"jwt\" }]\n[b]\naccess-token = [{ format = \"opaque\" }]\n")).unwrap_err();
        assert!(e.contains("one format"), "{e}");
    }

    /// **Every password form signs in as the stored username and confirms unconfirmed pending
    /// accounts on post-reset sign-in, before anything else runs**: all five actions declared once,
    /// first in html-mfa's chain (before `require-mfa`), and given a chain in
    /// default-authenticator, which has none of its own.
    #[test]
    fn every_password_form_signs_in_as_the_stored_username() {
        let out = render(&shipped_base(), &parse_asking("")).expect("renders");
        assert_eq!(
            out.matches("<id>username-lookup</id>").count(),
            1,
            "one action"
        );
        assert_eq!(
            out.matches("<id>subject-to-stored-username</id>").count(),
            2,
            "an action and its procedure"
        );
        assert_eq!(
            out.matches("<id>post-reset-confirm-assess</id>").count(),
            2,
            "an action and its procedure"
        );
        assert_eq!(
            out.matches("<id>post-reset-confirm-record</id>").count(),
            1,
            "one action"
        );
        assert_eq!(
            out.matches("<id>post-reset-confirm-lookup</id>").count(),
            1,
            "one action"
        );
        for form in ["default-authenticator", "html-mfa"] {
            let at = out.find(&format!("<id>{form}</id>")).unwrap();
            let chain = &out[at..at + out[at..].find("</authenticator>").unwrap()];
            let order: Vec<usize> = [
                "username-lookup",
                "subject-to-stored-username",
                "post-reset-confirm-assess",
                "post-reset-confirm-record",
                "post-reset-confirm-lookup",
            ]
            .iter()
            .map(|a| chain.find(&format!("<login>{a}</login>")).expect(a))
            .collect();
            assert!(
                order.windows(2).all(|w| w[0] < w[1]),
                "{form}: chain order: {chain}"
            );
            if let Some(r) = chain.find("<login>require-mfa</login>") {
                assert!(
                    *order.last().unwrap() < r,
                    "{form}: post-reset chain before require-mfa: {chain}"
                );
            }
        }
        let totp = out.find("<id>totp1</id>").unwrap();
        assert!(
            !out[totp..totp + out[totp..].find("</authenticator>").unwrap()]
                .contains("username-lookup"),
            "not a password form"
        );
        assert_eq!(out.matches("<procedures>").count(), 1);
    }

    /// With an account-id subject the stored username and post-reset confirmation come first, the id swap last.
    #[test]
    fn the_stored_username_precedes_an_account_id_swap() {
        let out = render(&shipped_base(), &parse_asking(ACCOUNT_ID)).expect("renders");
        let mfa = out.find("<id>html-mfa</id>").unwrap();
        let chain = &out[mfa..mfa + out[mfa..].find("</authenticator>").unwrap()];
        let order: Vec<usize> = [
            "subject-to-stored-username",
            "post-reset-confirm-assess",
            "post-reset-confirm-record",
            "post-reset-confirm-lookup",
            "require-mfa",
            "subject-lookup",
            "subject-to-account-id",
        ]
        .iter()
        .map(|a| chain.find(&format!("<login>{a}</login>")).unwrap())
        .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{chain}");
        assert_eq!(out.matches("<procedures>").count(), 1);
    }

    /// **An introspection gives a JWT only for an access token**: `token-service-introspect` uses
    /// `introspect-access-token-jwt`, whose script checks `context.presentedToken.data.purpose ===
    /// "access_token"` and returns `{ active: false }` for anything else.
    #[test]
    fn phantom_jwt_introspection_refuses_non_access_tokens() {
        let out = render(&shipped_base(), &parse("")).expect("renders");
        let ep_start = out
            .find("<id>token-service-introspect</id>")
            .expect("introspect endpoint");
        let ep_end = ep_start
            + out[ep_start..]
                .find("</endpoint>")
                .expect("endpoint closes");
        let ep = &out[ep_start..ep_end];
        let kind_at = ep
            .find("<endpoint-kind>oauth-introspect</endpoint-kind>")
            .expect("endpoint-kind");
        let proc_at = ep
            .find("<introspect-endpoint-procedures>")
            .expect("endpoint procedure wired");
        assert!(kind_at < proc_at, "wired after endpoint-kind: {ep}");
        assert!(
            ep.contains(
                "<introspect-endpoint-procedures>\n            \
                 <flow>oauth-introspect-application-jwt</flow>\n            \
                 <procedure>introspect-access-token-jwt</procedure>\n          \
                 </introspect-endpoint-procedures>"
            ),
            "{ep}"
        );

        assert_eq!(out.matches("<procedures>").count(), 1);
        let tp_start = out
            .find("<token-procedure>")
            .expect("token-procedure declared");
        let tp_end = tp_start
            + out[tp_start..]
                .find("</token-procedure>")
                .expect("token-procedure closes");
        let tp = &out[tp_start..tp_end];
        let id_at = tp
            .find("<id>introspect-access-token-jwt</id>")
            .expect("procedure id");
        let flow_at = tp
            .find("<flow>oauth-introspect-application-jwt</flow>")
            .expect("procedure flow");
        let script_at = tp.find("<script>").expect("procedure script");
        assert!(
            id_at < flow_at && flow_at < script_at,
            "YANG key order id, flow, script: {tp}"
        );

        let b64 = tp
            .split("<script>")
            .nth(1)
            .unwrap()
            .split("</script>")
            .next()
            .unwrap();
        let js = String::from_utf8(b64_decode(b64).expect("valid base64")).expect("utf-8 script");
        assert_eq!(js, INTROSPECT_JWT_SCRIPT);
        assert!(js.contains("function result(context)"), "{js}");
        assert!(
            js.contains(r#"context.presentedToken.data.purpose === "access_token""#),
            "{js}"
        );
        assert!(
            js.contains(
                "defaultAtJwtIssuer.issue(context.presentedToken.data, context.delegation)"
            ),
            "{js}"
        );
        assert!(js.contains("return { active: false };"), "{js}");
    }

    /// With the username rule as well, every procedure still lands in the one list.
    #[test]
    fn the_username_rule_and_the_subject_share_one_procedures_list() {
        let t = format!(
            "{ACCOUNT_ID}registration = [{{ username-is-email = false, usernames-are-local-parts = true }}]\n"
        );
        let out = render(&shipped_base(), &parse(&t)).expect("renders");
        assert_eq!(out.matches("<procedures>").count(), 1, "{out}");
        for id in [
            "username-is-a-local-part",
            "subject-to-account-id",
            "account-manager-claims-provider",
            "introspect-access-token-jwt",
        ] {
            assert!(out.contains(&format!("<id>{id}</id>")), "{id}");
        }
    }

    /// Nothing changes for a server that names no subject, or names the username.
    #[test]
    fn a_username_subject_leaves_the_server_as_it_was() {
        let base = shipped_base();
        let plain = render(&base, &parse("")).unwrap();
        let named = render(&base, &parse("[x]\nsubject = [{ value = \"username\" }]\n")).unwrap();
        assert_eq!(plain, named);
        assert!(!plain.contains("subject-lookup"));
    }

    /// A party that takes an opaque id is allowed with an account-id subject; a party that builds
    /// an address from the subject is refused, by either route.
    #[test]
    fn an_account_id_subject_refuses_only_parties_that_want_an_address() {
        let github = format!(
            "{ACCOUNT_ID}saml-service-provider = [{{ id = \"https://github.com/enterprises/acme\", name = \"GitHub\", assertion-consumer-service = \"https://github.com/enterprises/acme/saml/consume\", sign-in = \"password-and-authenticator-app\" }}]\n"
        );
        render(&shipped_base(), &parse(&github)).expect("an opaque-id party renders");
        let domain = format!(
            "{ACCOUNT_ID}saml-service-provider = [{{ id = \"urn:federation:MicrosoftOnline\", name = \"Entra\", assertion-consumer-service = \"https://login.microsoftonline.com/login.srf\", subject-domain = \"member.acme.example\" }}]\n"
        );
        let e = render(&shipped_base(), &parse(&domain)).unwrap_err();
        assert!(e.contains("address built from the subject"), "{e}");
        let idp_email = format!(
            "{ACCOUNT_ID}saml-service-provider = [{{ id = \"urn:federation:MicrosoftOnline\", name = \"Entra\", assertion-consumer-service = \"https://login.microsoftonline.com/login.srf\", attributes = [\"IDPEmail\"] }}]\n"
        );
        let e = render(&shipped_base(), &parse(&idp_email)).unwrap_err();
        assert!(e.contains("address built from the subject"), "{e}");
    }

    #[test]
    fn the_username_is_lowercased_on_the_page_only_where_usernames_are_local_parts() {
        let dir = format!(
            "{}/../../../../components/curity/file-config/main",
            env!("CARGO_MANIFEST_DIR")
        );
        for page in ["authenticate.vm", "create-account.vm"] {
            let base = std::fs::read_to_string(format!("{dir}/{page}")).expect("ships");
            let on = lowercased(&base, &parse("[b]\nregistration = [{ username-is-email = false, usernames-are-local-parts = true }]\n")).unwrap();
            assert!(
                on.contains("toLowerCase()") && on.contains("$!nonceAttr"),
                "{page}"
            );
            assert!(!on.lines().any(|l| l.trim() == LOWERCASE_MARKER), "{page}");
            let off = lowercased(
                &base,
                &parse("[t]\nregistration = [{ username-is-email = false }]\n"),
            )
            .unwrap();
            assert!(
                !off.contains("toLowerCase()")
                    && !off.lines().any(|l| l.trim() == LOWERCASE_MARKER),
                "{page}"
            );
            assert_eq!(
                off.lines().count() + 1,
                base.lines().count(),
                "{page}: only the marker goes"
            );
        }
    }

    /// **A page offers only what its server does**: an agreement where there are terms, and a
    /// mailed link where there is mail.
    #[test]
    fn the_pages_ask_for_terms_and_offer_mail_only_where_there_are_some() {
        let dir = format!(
            "{}/../../../../components/curity/file-config/main",
            env!("CARGO_MANIFEST_DIR")
        );
        let page = |name: &str| std::fs::read_to_string(format!("{dir}/{name}")).expect("ships");

        let sign_up = page("create-account.vm");
        let (with, without) = (
            shown(&sign_up, "TERMS", true).unwrap(),
            shown(&sign_up, "TERMS", false).unwrap(),
        );
        assert!(
            with.contains("type=\"checkbox\"") && !with.contains("_TERMS@\n    <div"),
            "{with}"
        );
        assert!(
            !without.contains("type=\"checkbox\"")
                && without.contains("name=\"agreeToTerms\" value=\"on\"")
        );
        assert!(
            !shown(&sign_up, "NO_TERMS", false)
                .unwrap()
                .contains("value=\"on\"")
        );

        let sign_in = page("authenticate.vm");
        assert!(
            shown(&sign_in, "MAIL", true)
                .unwrap()
                .contains("$_authUrl/forgot-password")
        );
        let without = shown(&sign_in, "MAIL", false).unwrap();
        assert!(!without.contains("$_authUrl/forgot-") && without.contains("$_registerUrl"));

        assert!(
            shown("no markers", "MAIL", true)
                .unwrap_err()
                .contains("##@IF_MAIL@")
        );
    }

    /// **A page says where to read a caught mail only where mail is caught.** Everywhere else no
    /// line of it is left: the address resolves to nothing there, and the deploy would be refused.
    #[test]
    fn the_pages_link_the_mail_catcher_only_where_mail_is_caught() {
        let root = format!(
            "{}/../../../../components/curity",
            env!("CARGO_MANIFEST_DIR")
        );
        let variant = std::fs::read_to_string(format!("{root}/variants/main.toml")).expect("ships");
        let renders = std::fs::read_to_string(format!("{root}/component.toml")).expect("ships");
        assert!(!mail_caught(&parse("")));
        assert!(!mail_caught(&parse(
            "[auth]\nmail-catcher = [{ in-use = \"false\" }]\n"
        )));
        assert!(mail_caught(&parse(
            "[auth]\nmail-catcher = [{ in-use = \"true\" }]\n"
        )));
        for (file, keys) in [
            (
                "forgot-password.messages",
                [
                    "view.success.no-email=",
                    "view.success.check-your-spam-folder=",
                ]
                .as_slice(),
            ),
            ("forgot-username.messages", &["view.success.p1="]),
            ("create-account.messages", &["view.success.spam-folder="]),
            (
                "account-activation.messages",
                &["view.newTokenSent.p1=", "otp.view.success.spam-folder="],
            ),
        ] {
            let base =
                std::fs::read_to_string(format!("{root}/file-config/main/{file}")).expect("ships");
            let (caught, sent) = (
                shown(&base, "MAIL_CAUGHT", true).unwrap(),
                shown(&base, "MAIL_CAUGHT", false).unwrap(),
            );
            for key in keys {
                assert!(caught.lines().any(|l| l.starts_with(key)), "{file}: {key}");
                assert!(!sent.lines().any(|l| l.starts_with(key)), "{file}: {key}");
            }
            assert!(
                caught.contains("config::origin.communication-smtp"),
                "{file}"
            );
            assert!(!sent.contains("$bt{{"), "{file}");
            assert!(
                !sent
                    .lines()
                    .any(|l| !l.starts_with('#') && l.contains("test system")),
                "{file}"
            );
            assert!(
                renders.contains(&format!("  \"{file}\",")),
                "{file} is rendered"
            );
            assert!(
                variant.contains(&format!("\"file-config/{file}\"")),
                "{file} is placed"
            );
        }
    }

    /// **One press sends a form once**, on every page: the guard sits in the fragment every page's
    /// layout parses, carries the page's nonce and leaves a form its own page has stopped.
    #[test]
    fn a_form_on_its_way_is_not_sent_again() {
        let root = format!(
            "{}/../../../../components/curity",
            env!("CARGO_MANIFEST_DIR")
        );
        let page =
            std::fs::read_to_string(format!("{root}/file-config/main/footer.vm")).expect("ships");
        let markup = page.split_once("*###").expect("a comment first").1;
        assert!(
            markup.contains("<script type=\"text/javascript\" $!nonceAttr>"),
            "{markup}"
        );
        assert!(
            markup.contains("event.defaultPrevented") && markup.contains("form.inert = true"),
            "{markup}"
        );
        assert!(markup.contains("event.persisted"), "{markup}");
        let variant = std::fs::read_to_string(format!("{root}/variants/main.toml")).expect("ships");
        assert!(
            variant.contains("\"/opt/idsvr/usr/share/templates/overrides/fragments/footer.vm\"")
        );
    }

    /// **Accounts are deactivated, never deleted, unless a system says otherwise; and updates are
    /// narrowed to `active`, `roles` and `name` under deny-by-default.**
    #[test]
    fn deleting_accounts_is_a_systems_choice_and_off_by_default() {
        let base = shipped_base();
        let admin = |out: &str| {
            let m = out.find("<id>group-authz</id>").unwrap();
            let list = m + out[m..].find("<rule-list>").unwrap();
            let end = list + out[list..].find("</rule-list>").unwrap();
            out[list..end].to_string()
        };
        let default = render(&base, &parse_asking("")).unwrap();
        let rules = admin(&default);
        assert!(
            rules.contains("<default-allow-read>false</default-allow-read>"),
            "{rules}"
        );
        assert!(
            rules.contains("<default-allow-write>false</default-allow-write>"),
            "{rules}"
        );
        assert!(
            rules.contains("<require-subject-match>false</require-subject-match>"),
            "{rules}"
        );
        assert!(
            !rules.contains("<access-operation>delete</access-operation>"),
            "{rules}"
        );
        assert!(
            !rules.contains("<access-operation>create</access-operation>"),
            "{rules}"
        );
        assert!(rules.contains("<access-operation>read</access-operation>\n              <attribute>account</attribute>"), "{rules}");
        assert!(
            rules.contains("<access-operation>update</access-operation>"),
            "deactivating is an update: {rules}"
        );
        for f in ["account.active", "account.roles", "account.name"] {
            assert!(
                rules.contains(&format!("<attribute>{f}</attribute>")),
                "missing {f}: {rules}"
            );
        }
        for forbidden in ["account.password", "account.userName", "account.emails"] {
            assert!(
                !rules.contains(forbidden),
                "unexpected {forbidden}: {rules}"
            );
        }
        let off = render(
            &base,
            &parse_asking("[x]\naccount-deletion = [{ allowed = false }]\n"),
        )
        .unwrap();
        assert_eq!(default, off);
        let on = render(
            &base,
            &parse_asking("[x]\naccount-deletion = [{ allowed = true }]\n"),
        )
        .unwrap();
        assert_eq!(
            admin(&on)
                .matches("<access-operation>delete</access-operation>")
                .count(),
            1,
            "{}",
            admin(&on)
        );
        assert!(admin(&on).contains("<name>delete-account</name>\n              <access-operation>delete</access-operation>\n              <attribute>account</attribute>\n              <decision>allow</decision>"), "{}", admin(&on));
        let e = render(&base, &parse_asking("[a]\naccount-deletion = [{ allowed = true }]\n[b]\naccount-deletion = [{ allowed = false }]\n")).unwrap_err();
        assert!(e.contains("whether accounts may be deleted"), "{e}");
    }

    /// **A system's note goes in front of the vendor's line on each page, and only there**; no
    /// note, the vendor's words; markup refused; two systems refused.
    #[test]
    fn enrolment_notes_lead_the_vendors_lines() {
        let dir = format!(
            "{}/../../../../components/curity/file-config/main",
            env!("CARGO_MANIFEST_DIR")
        );
        let reg = std::fs::read_to_string(format!("{dir}/totp-register.messages")).expect("ships");
        let codes =
            std::fs::read_to_string(format!("{dir}/recovery-codes.messages")).expect("ships");
        let t = "[acme]\nenrolment-notes = [{ authenticator = \"Keep going after this.\", recovery-codes = \"Last step. Save these codes.\" }]\n";
        let out = noted(&reg, &parse(t), "view.p1=", |n| n.authenticator.as_deref()).unwrap();
        assert!(
            out.contains("view.p1=Keep going after this. Scan the QR code"),
            "{out}"
        );
        let out = noted(&codes, &parse(t), "view.codes.description=", |n| {
            n.recovery_codes.as_deref()
        })
        .unwrap();
        assert!(
            out.contains(
                "view.codes.description=Last step. Save these codes. These recovery codes"
            ),
            "{out}"
        );
        assert_eq!(
            noted(&reg, &parse(""), "view.p1=", |n| n.authenticator.as_deref()).unwrap(),
            reg
        );
        let only_codes = "[x]\nenrolment-notes = [{ recovery-codes = \"Save them.\" }]\n";
        assert_eq!(
            noted(&reg, &parse(only_codes), "view.p1=", |n| n
                .authenticator
                .as_deref())
            .unwrap(),
            reg
        );
        let e = noted(
            &reg,
            &parse("[x]\nenrolment-notes = [{ authenticator = \"<b>hi</b>\" }]\n"),
            "view.p1=",
            |n| n.authenticator.as_deref(),
        )
        .unwrap_err();
        assert!(e.contains("plain text"), "{e}");
        let e = noted(&reg, &parse("[a]\nenrolment-notes = [{ authenticator = \"x\" }]\n[b]\nenrolment-notes = [{ authenticator = \"y\" }]\n"), "view.p1=", |n| n.authenticator.as_deref()).unwrap_err();
        assert!(e.contains("contributed more than once"), "{e}");
    }

    /// **The page a password-reset link opens moves on only when pressed.** The reset token is
    /// spent by the GET this page sends on to `reset-password`; the vendor's sends it from a
    /// script on load, so a mail scanner that renders pages would spend the token before its
    /// person reads the mail. The shipped override carries no script, keeps the vendor's GET to
    /// `$_action` with its hidden fields, and the variant places it over the vendor's page.
    #[test]
    fn the_reset_link_landing_waits_for_a_click() {
        let root = format!(
            "{}/../../../../components/curity",
            env!("CARGO_MANIFEST_DIR")
        );
        let page =
            std::fs::read_to_string(format!("{root}/file-config/main/set-password-landing.vm"))
                .expect("ships");
        let markup: String = page
            .lines()
            .filter(|l| !l.trim_start().starts_with('*') && !l.starts_with("#*"))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in [
            "<script",
            "submit()",
            "layouts/redirect",
            "http-equiv",
            "onload",
        ] {
            assert!(
                !markup.to_lowercase().contains(&forbidden.to_lowercase()),
                "{forbidden} in the landing page"
            );
        }
        assert!(
            markup.contains(r#"<form method="get" action="$_tr.encodeHtmlAttribute($_action)">"#),
            "{markup}"
        );
        assert!(
            markup.contains("$formParameters.entrySet()") && markup.contains(r#"type="hidden""#),
            "{markup}"
        );
        assert_eq!(
            markup.matches(r#"<button type="submit""#).count(),
            1,
            "{markup}"
        );
        let words =
            std::fs::read_to_string(format!("{root}/file-config/main/set-password.messages"))
                .expect("ships");
        for key in [
            "view.landing.head1",
            "view.landing.p1",
            "view.landing.button",
        ] {
            assert!(
                words.lines().any(|l| l.starts_with(&format!("{key}="))),
                "{key}"
            );
            assert!(
                markup.contains(&format!("authenticator.html-form.set-password.{key}")),
                "{key}"
            );
        }
        let variant = std::fs::read_to_string(format!("{root}/variants/main.toml")).expect("ships");
        assert!(variant.contains(r#""file-config/set-password-landing.vm" = "/opt/idsvr/usr/share/templates/overrides/authenticator/html-form/set-password/landing.vm""#));
        assert!(variant.contains(r#""file-config/set-password.messages"   = "/opt/idsvr/usr/share/messages/overrides/en/authenticator/html-form/set-password/messages""#));
    }

    const CLAIMS: &str = r#"
[shop]
scope = [{ id = "data" }]
account-claim = [{ name = "role", scope = "data" }, { name = "teams", scope = "data" }]
registration = [{ username-is-email = false, self-registration = false }]
"#;

    /// **Account claims**: declared from the attribute, listed in the contributed scope, mapped
    /// into the access token and the id token — and nowhere for a server that asks for none.
    #[test]
    fn account_claims_reach_the_scope_and_both_tokens() {
        let out = render(&shipped_base(), &parse(CLAIMS)).expect("renders");
        for name in ["role", "teams"] {
            assert!(
                out.contains(&format!("<name>{name}</name>\n")),
                "{name} declared"
            );
            assert!(
                out.contains(&format!(
                    "<input-attribute-names>{name}</input-attribute-names>"
                )),
                "{name} read"
            );
            assert!(
                out.contains(&format!("<claims>{name}</claims>")),
                "{name} in the scope"
            );
        }
        let section = |tag: &str| {
            let a = out.find(&format!("<{tag}>")).unwrap();
            out[a..a + out[a..].find(&format!("</{tag}>")).unwrap()].to_string()
        };
        assert!(section("access_token").contains("<claim>teams</claim>"));
        assert!(section("id_token").contains("<claim>teams</claim>"));
        assert!(
            !render(&shipped_base(), &parse(""))
                .unwrap()
                .contains("<claim>teams</claim>")
        );
    }

    #[test]
    fn an_account_claim_must_be_new_and_in_a_contributed_scope() {
        let e = render(
            &shipped_base(),
            &parse("[x]\naccount-claim = [{ name = \"email\", scope = \"profile\" }]\n"),
        )
        .unwrap_err();
        assert!(
            e.contains("already a claim") && e.contains("no contribution declares"),
            "{e}"
        );
        let e = render(&shipped_base(), &parse(&format!("{ACCOUNT_ID}scope = [{{ id = \"data\" }}]\naccount-claim = [{{ name = \"role\", scope = \"data\" }}]\n"))).unwrap_err();
        assert!(e.contains("account-id subject"), "{e}");
    }

    const SIGN_CLIENT: &str = r#"
[signing]
oauth-client = [{ id = "signing", authentication = "none", redirect-uris = ["http://127.0.0.1/callback"], proof-key = { required = true, disallowed-methods = ["plain"] }, scopes = ["openid", "profile", "email"], capabilities = ["code"], claims-mapper = "sign-access" }]
"#;

    /// **A client takes `sign-access`, and the renderer derives it from the default**: `name` is in
    /// the access token for that client's audience and no other's. The leaf sits after `scope` and
    /// before `user-authentication`, where the schema wants it; the mapper is a copy of the default
    /// with `name` added to its access token; the server's default mapper is left without it.
    #[test]
    fn sign_access_is_derived_from_the_default_with_name_in_the_access_token() {
        let out = render(&shipped_base(), &parse(SIGN_CLIENT)).expect("renders");

        // The client names the mapper, after its scopes and before its authenticator.
        let client = out
            .find("<id>signing</id>")
            .expect("the client is declared");
        let end = out[client..].find("</client>").unwrap() + client;
        let block = &out[client..end];
        let (scope, mapper, ua) = (
            block.find("<scope>email</scope>").expect("scope"),
            block
                .find("<claims-mapper>sign-access</claims-mapper>")
                .expect("the mapper leaf"),
            block
                .find("<user-authentication>")
                .expect("user-authentication"),
        );
        assert!(
            scope < mapper && mapper < ua,
            "the leaf is misplaced:\n{block}"
        );

        // The derived mapper exists, with id `sign-access` and `name` in its access token.
        let m = out
            .find("<id>sign-access</id>")
            .expect("the mapper is derived");
        let m_end = out[m..].find("</claims-mapper>").unwrap() + m;
        let mapper_block = &out[m..m_end];
        let acc = mapper_block.find("<access_token>").unwrap();
        let acc_end = mapper_block[acc..].find("</access_token>").unwrap() + acc;
        assert!(
            mapper_block[acc..acc_end].contains("<claim>name</claim>"),
            "name in sign-access access token:\n{mapper_block}"
        );
        // Derived, not hand-copied: it carries the default's own access-token claims too.
        assert!(mapper_block[acc..acc_end].contains("<claim>email</claim>"));

        // The server's default mapper keeps `name` out of its access token — no other client gains it.
        // (Scoped to the claims-mappers container; `<id>default</id>` also names a service role.)
        let mappers = out.find("<claims-mappers>").unwrap();
        let d = mappers + out[mappers..].find("<id>default</id>").unwrap();
        let d_end = out[d..].find("</claims-mapper>").unwrap() + d;
        let default_block = &out[d..d_end];
        let dacc = default_block.find("<access_token>").unwrap();
        let dacc_end = default_block[dacc..].find("</access_token>").unwrap() + dacc;
        assert!(
            !default_block[dacc..dacc_end].contains("<claim>name</claim>"),
            "default access token must not carry name:\n{default_block}"
        );
        // And it is placed before the default-claims-mapper pointer, inside the container.
        assert!(
            out.find("<id>sign-access</id>").unwrap()
                < out.find("<default-claims-mapper>").unwrap()
        );
    }

    /// **The derivation is dormant unless a client names it**: a server with no `sign-access`
    /// client gets no second mapper.
    #[test]
    fn sign_access_is_not_derived_when_no_client_names_it() {
        let plain = r#"
[signing]
oauth-client = [{ id = "signing", authentication = "none", redirect-uris = ["http://127.0.0.1/callback"], proof-key = { required = true, disallowed-methods = ["plain"] }, scopes = ["openid"], capabilities = ["code"] }]
"#;
        let out = render(&shipped_base(), &parse(plain)).expect("renders");
        assert!(!out.contains("<id>sign-access</id>"), "no mapper derived");
        assert!(
            !out.contains("<claims-mapper>sign-access</claims-mapper>"),
            "no leaf emitted"
        );
    }

    /// **`default` names the server's own mapper** — allowed, emitted, and nothing derived.
    #[test]
    fn a_client_may_name_the_default_mapper() {
        let t = GATEWAY.replace(
            "capabilities = [\"code\"] }]",
            "capabilities = [\"code\"], claims-mapper = \"default\" }]",
        );
        let out = render(BASE, &parse(&t)).expect("renders");
        assert!(
            out.contains("<claims-mapper>default</claims-mapper>"),
            "the leaf is emitted"
        );
        assert!(
            !out.contains("<id>sign-access</id>"),
            "nothing derived for `default`"
        );
    }

    /// **An unknown mapper is refused by contributor**, not left as a dangling reference for Curity.
    #[test]
    fn an_unknown_claims_mapper_is_refused() {
        let t = SIGN_CLIENT.replace("sign-access", "whatever");
        let e = render(&shipped_base(), &parse(&t)).unwrap_err();
        assert!(
            e.contains("claims-mapper `whatever`") && e.contains("sign-access"),
            "{e}"
        );
    }

    /// **Sign-up off** takes the account manager's registration out, and only when asked.
    #[test]
    fn self_registration_off_removes_enable_registration() {
        let out = render(&shipped_base(), &parse(CLAIMS)).expect("renders");
        assert!(
            !out.contains("<enable-registration>"),
            "registration removed"
        );
        assert!(
            render(&shipped_base(), &parse(""))
                .unwrap()
                .contains("<enable-registration>")
        );
        let floored = format!(
            "{CLAIMS}sign-in-floor = [{{ sign-in = \"password-and-authenticator-app\" }}]\n"
        );
        let e = render(&shipped_base(), &parse(&floored)).unwrap_err();
        assert!(
            e.contains("self-registration off beside a sign-in floor"),
            "{e}"
        );
    }

    /// **The rule for Entra's usernames**: its own procedure at both password forms, exclusive of
    /// the local-part rule.
    #[test]
    fn the_upn_rule_is_its_own_procedure_and_excludes_the_local_part_rule() {
        let t = "[acme]\nregistration = [{ username-is-email = false, usernames-are-upn-local-parts = true }]\n";
        let out = render(&shipped_base(), &parse_asking(t)).expect("renders");
        assert!(out.contains("<id>username-is-a-upn-local-part</id>"));
        assert_eq!(
            out.matches(
                "<validation-procedure>username-is-a-upn-local-part</validation-procedure>"
            )
            .count(),
            2
        );
        assert!(!out.contains("username-is-a-local-part<"));
        let both = "[x]\nregistration = [{ username-is-email = false, usernames-are-local-parts = true, usernames-are-upn-local-parts = true }]\n";
        assert!(
            render(&shipped_base(), &parse(both))
                .unwrap_err()
                .contains("one rule")
        );
    }

    #[test]
    fn two_subjects_are_refused() {
        let t = "[a]\nsubject = [{ value = \"username\" }]\n[b]\nsubject = [{ value = \"account-id\" }]\n";
        let e = render(&shipped_base(), &parse(t)).unwrap_err();
        assert!(e.contains("one kind of subject"), "{e}");
    }

    /// **Under a floor, the other password form's sign-up needs the floor's login first**, and
    /// the floor's own form keeps its sign-up open.
    #[test]
    fn a_floor_closes_the_other_password_forms_registration() {
        let base = std::fs::read_to_string(format!(
            "{}/../../../../components/curity/file-config/main/config.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the base ships with the module");
        let floored =
            "[shop]\nsign-in-floor = [{ sign-in = \"password-and-authenticator-app\" }]\n";
        let out = render(&base, &parse(floored)).expect("renders");
        let lock = "<required-authenticator-for-registration>html-mfa</required-authenticator-for-registration>";
        assert_eq!(
            out.matches(lock).count(),
            1,
            "only default-authenticator: {out}"
        );
        let default = out.find("<id>default-authenticator</id>").unwrap();
        let mfa = out.find("<id>html-mfa</id>").unwrap();
        let at = out.find(lock).unwrap();
        assert!(
            default < at && at < mfa,
            "the lock is default-authenticator's"
        );

        let unfloored = render(
            &base,
            &parse("[x]\nsign-in-floor = [{ sign-in = \"password\" }]\n"),
        )
        .unwrap();
        assert!(!unfloored.contains("<required-authenticator-for-registration>"));
        assert!(
            !render(&base, &parse(""))
                .unwrap()
                .contains("<required-authenticator-for-registration>")
        );
    }

    #[test]
    fn a_login_below_the_floor_is_refused_by_name() {
        let t = r#"
[shop]
sign-in-floor = [{ sign-in = "password-and-authenticator-app" }]
[operator-cli]
oauth-client = [{ id = "cli", authentication = "secret", redirect-uris = ["http://p/"], capabilities = ["code"], sign-in = "password" }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(
            e.contains("client `cli` signs in with `password`, below this server's floor"),
            "{e}"
        );
    }

    #[test]
    fn a_saml_party_takes_the_floor_too() {
        let t = r#"
[x]
sign-in-floor = [{ sign-in = "password-and-authenticator-app" }]
saml-service-provider = [{ id = "urn:federation:MicrosoftOnline", name = "Entra", assertion-consumer-service = "https://login.microsoftonline.com/login.srf" }]
"#;
        let out = render(&saml_base(), &parse(t)).expect("renders");
        assert!(
            out.contains("<allowed-authenticators>html-mfa</allowed-authenticators>"),
            "{out}"
        );
    }

    #[test]
    fn two_floors_are_refused() {
        let t = r#"
[a]
sign-in-floor = [{ sign-in = "password" }]
[b]
sign-in-floor = [{ sign-in = "password-and-authenticator-app" }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("one sign-in floor"), "{e}");
    }

    #[test]
    fn a_sign_in_the_provider_cannot_serve_is_refused() {
        let base = BASE.replace("<id>html-mfa</id>", "<id>something-else</id>");
        let t = r#"
[x]
oauth-client = [{ id = "web", authentication = "secret", redirect-uris = ["http://p/"], capabilities = ["code"], sign-in = "password-and-authenticator-app" }]
"#;
        let e = render(&base, &parse(t)).unwrap_err();
        assert!(
            e.contains("authenticator `html-mfa`, which the provider"),
            "{e}"
        );
    }

    #[test]
    fn a_client_may_pin_a_contributed_upstream_oidc_authenticator() {
        let via_sign_in = r#"
[shop]
oauth-client = [{ id = "shop", authentication = "secret", redirect-uris = ["https://shop.acme.example/"], capabilities = ["code"], sign-in = "acme" }]
upstream-oidc = [{ id = "acme", configuration-url = "https://id.acme.example/oauth/v2/oauth-anonymous/.well-known/openid-configuration", client-id = "shop", client-secret-length = 64, scopes = ["openid", "profile"] }]
"#;
        let out = render(BASE, &parse(via_sign_in)).expect("renders");
        let client = out.find("<id>shop</id>").unwrap();
        let end = out[client..].find("</client>").unwrap();
        assert!(
            out[client..client + end]
                .contains("<allowed-authenticators>acme</allowed-authenticators>"),
            "{out}"
        );
        assert!(!out[client..client + end].contains("default-authenticator"));

        let via_upstream_oidc =
            via_sign_in.replace("sign-in = \"acme\"", "upstream-oidc = \"acme\"");
        let out = render(BASE, &parse(&via_upstream_oidc)).expect("renders");
        let client = out.find("<id>shop</id>").unwrap();
        let end = out[client..].find("</client>").unwrap();
        assert!(
            out[client..client + end]
                .contains("<allowed-authenticators>acme</allowed-authenticators>"),
            "{out}"
        );

        let both = via_sign_in.replace(
            "sign-in = \"acme\"",
            "sign-in = \"acme\", upstream-oidc = \"acme\"",
        );
        let e = render(BASE, &parse(&both)).unwrap_err();
        assert!(e.contains("both `sign-in` and `upstream-oidc`"), "{e}");
    }

    #[test]
    fn an_unknown_sign_in_is_refused_by_name() {
        let e = render(
            BASE,
            &parse(
                "[x]\noauth-client = [{ id = \"a\", authentication = \"secret\", capabilities = [\"code\"], sign-in = \"totp\" }]\n",
            ),
        )
        .unwrap_err();
        assert!(e.contains("totp"), "{e}");
        let e: Result<BTreeMap<String, Contribution>, _> =
            toml::from_str("[x]\nsign-in-floor = [{ sign-in = \"totp\" }]\n");
        assert!(e.unwrap_err().to_string().contains("totp"));
    }

    /// The base with a SAML IdP profile whose parties are contributed, and the two
    /// attributes `config.xml` declares.
    fn saml_base() -> String {
        BASE.replace(
            "</config>",
            "  <attributes>\n    <attribute>\n      <name>IDPEmail</name>\n    </attribute>\n    \
             <attribute>\n      <name>http://schemas.microsoft.com/claims/authnmethodsreferences</name>\n    \
             </attribute>\n  </attributes>\n  <service-providers>\n  </service-providers>\n</config>",
        )
    }

    /// **RFC 4648 section 10's own vectors**, both directions. A hand-written codec is only
    /// defensible if the standard's examples pin it, and the padding cases are where such a
    /// thing goes wrong.
    #[test]
    fn base64_is_the_standards_base64() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(plain.as_bytes()), encoded, "encoding {plain:?}");
            assert_eq!(
                b64_decode(encoded).map(|b| String::from_utf8(b).unwrap()),
                Some(plain.to_string()),
                "decoding {encoded:?}",
            );
        }
        // Whitespace inside an XML element is not part of the payload, and the base's own
        // value is written across lines.
        assert_eq!(b64_decode("Zm9v\n  YmFy").unwrap(), b"foobar");
        // A round trip over bytes that are not text, which a logo's SVG is not either.
        let raw: Vec<u8> = (0u8..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&raw)).unwrap(), raw);
    }

    fn brand_base() -> String {
        concat!(
            "<config>\n",
            "  <template-variables>\n",
            "    <name>_configured_logo_path</name>\n",
            "    <value>data:image/svg+xml;base64,QkxVRVRFWFQ=</value>\n",
            "  </template-variables>\n",
            "  <template-variables>\n",
            "    <name>_configured_logo_email_path</name>\n",
            "    <value>data:image/svg+xml;base64,QkxVRVRFWFQ=</value>\n",
            "  </template-variables>\n",
            // "base {}" — the module's own stylesheet, which must survive.
            "  <theme-css-properties>YmFzZSB7fQ==</theme-css-properties>\n",
            "</config>",
        )
        .to_string()
    }

    const BRAND: &str = r#"
[acme]
brand = [{ logo = "data:image/svg+xml;base64,QUNNRQ==", theme-css = ":root { --color-spot: #06b6d4; }" }]
"#;

    /// **A contributed brand replaces both logos and keeps the module's stylesheet.**
    #[test]
    fn a_brand_replaces_the_logo_and_appends_to_the_theme() {
        let out = render(&brand_base(), &parse(BRAND)).expect("renders");
        assert_eq!(
            out.matches("data:image/svg+xml;base64,QUNNRQ==").count(),
            2,
            "both the page logo and the email logo are the contributor's: {out}",
        );
        assert!(
            !out.contains("QkxVRVRFWFQ="),
            "and the base's own mark is gone: {out}",
        );

        let css = String::from_utf8(
            b64_decode(
                out.split("<theme-css-properties>")
                    .nth(1)
                    .unwrap()
                    .split("</theme-css-properties>")
                    .next()
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        // **Appended, not replaced** — the module's accessibility fixes live in the base
        // stylesheet, and a contributor that replaced it would silently lose them.
        assert!(
            css.contains("base {}"),
            "the module's css survives: {css:?}"
        );
        assert!(
            css.contains("--color-spot: #06b6d4"),
            "and the palette wins: {css:?}"
        );
        assert!(
            css.find("base {}").unwrap() < css.find("--color-spot").unwrap(),
            "the contributor comes last, so its properties override: {css:?}",
        );
    }

    /// **A brand's `name` is the TOTP issuer an authenticator app shows**, escaped, and a brand
    /// without one leaves the base's issuer alone.
    #[test]
    fn a_brand_name_is_the_authenticator_issuer() {
        let base = brand_base().replace(
            "</config>",
            "  <generated-key-config>\n    <issuer>Unnamed identity server</issuer>\n  </generated-key-config>\n</config>",
        );
        let named = r#"
[acme]
brand = [{ logo = "data:,x", name = "Acme & Co" }]
"#;
        let out = render(&base, &parse(named)).expect("renders");
        assert!(out.contains("<issuer>Acme &amp; Co</issuer>"), "{out}");
        let out = render(&base, &parse(BRAND)).expect("renders");
        assert!(
            out.contains("<issuer>Unnamed identity server</issuer>"),
            "{out}"
        );
    }

    /// **The username field isn't called "Email" when it isn't one**: with a separate email field,
    /// the page would ask for "Email" twice.
    #[test]
    fn the_username_label_follows_whether_it_is_an_address() {
        let base = "view.username=Email\nview.terms=I agree to the terms.\n";

        let out = messages(
            base,
            &parse("[acme]\nregistration = [{ username-is-email = false }]\n"),
        )
        .expect("renders");
        assert!(out.contains("view.username=Username"), "relabelled: {out}");
        assert!(!out.contains("view.username=Email"), "and not both: {out}");

        let refused = "view.username=Email\nerror.validation.accountId.duplicate=This email address already has an account. Sign in instead.\n";
        let named = messages(
            refused,
            &parse("[acme]\nregistration = [{ username-is-email = false }]\n"),
        )
        .unwrap();
        assert!(
            named.contains("duplicate=The username you gave is already registered"),
            "{named}"
        );
        assert_eq!(messages(refused, &parse("")).unwrap(), refused);

        // Where the username *is* the address, the base's label is right and stays.
        let out = messages(
            base,
            &parse("[other]\nregistration = [{ username-is-email = true }]\n"),
        )
        .expect("renders");
        assert!(out.contains("view.username=Email"), "left alone: {out}");

        // And a system that says nothing keeps the base, as with every other construct.
        assert_eq!(messages(base, &parse("")).unwrap(), base);
    }

    /// **An empty `logo-email` puts a word of its own there and doesn't blank the variable.** An
    /// empty `<value></value>` is fine for an XML parser, but the product's schema refuses it and
    /// the server doesn't start.
    #[test]
    fn a_server_that_wants_no_mark_in_its_mail_says_so_with_the_sentinel() {
        let none = parse("[acme]\nbrand = [{ logo = \"data:page\", logo-email = \"\" }]\n");
        let out = render(&brand_base(), &none).expect("renders");
        // Not blank: the product's schema refuses an empty value and the server will not boot.
        assert!(!out.contains("<value></value>"), "never blanked: {out}");
        // And not absent: the product then substitutes its own logo, which is the defect.
        assert!(
            out.contains("<name>_configured_logo_email_path</name>"),
            "kept: {out}"
        );
        assert!(
            out.contains(&format!("<value>{NO_MAIL_LOGO}</value>")),
            "{out}"
        );
        assert!(
            out.contains("<name>_configured_logo_path</name>"),
            "the page keeps its own: {out}"
        );
        assert!(out.contains("data:page"), "{out}");

        // Absent still means the page's mark.
        let absent = parse("[acme]\nbrand = [{ logo = \"data:page\" }]\n");
        let out = render(&brand_base(), &absent).expect("renders");
        assert!(
            out.contains("<name>_configured_logo_email_path</name>"),
            "{out}"
        );
        assert_eq!(
            out.matches("data:page").count(),
            2,
            "page and mail both: {out}"
        );

        // And a mark of its own is used as given.
        let own = parse("[acme]\nbrand = [{ logo = \"data:page\", logo-email = \"data:mail\" }]\n");
        let out = render(&brand_base(), &own).expect("renders");
        assert!(out.contains("data:mail"), "{out}");
    }

    /// **The sender's name reaches the words it mails, and an unnamed server names nobody.** The
    /// vendor's own footer reads "This email is sent by Curity", and a mail that names one company
    /// under another's domain is what a filter is made to catch.
    #[test]
    fn the_mailed_words_name_the_sending_server() {
        let base = "email.subject=Confirm your email address\n\
                    email.footer=You received this message because this address was given to @BRAND@.\n";

        let out = mail_worded(
            base,
            &parse("[acme]\nbrand = [{ name = \"Acme\", logo = \"data:x\" }]\n"),
        )
        .expect("renders");
        assert!(out.contains("was given to Acme."), "{out}");
        assert!(
            !out.contains("@BRAND@"),
            "no token survives to a mailbox: {out}"
        );

        // A server nobody names says so in a way that reads as deliberate, and never says the
        // vendor's name.
        let out = mail_worded(base, &parse("[other]\n")).expect("renders");
        assert!(out.contains("was given to this service."), "{out}");
        assert!(!out.to_lowercase().contains("curity"), "{out}");

        // A brand without a name is not a name.
        let out = mail_worded(base, &parse("[acme]\nbrand = [{ logo = \"data:x\" }]\n"))
            .expect("renders");
        assert!(out.contains("this service"), "{out}");

        // Two contributors are refused by name rather than resolved by ordering.
        let two = "[acme]\nbrand = [{ name = \"Acme\", logo = \"data:x\" }]\n\
                   [other]\nbrand = [{ name = \"Other\", logo = \"data:y\" }]\n";
        let err = mail_worded(base, &parse(two)).unwrap_err();
        assert!(
            err.contains("one sender") && err.contains("acme") && err.contains("other"),
            "{err}"
        );

        // And a base that has stopped saying who sent it is a defect, not a pass-through.
        let err = mail_worded(
            "email.subject=Confirm your email address\n",
            &parse("[other]\n"),
        )
        .unwrap_err();
        assert!(err.contains("`@BRAND@`"), "{err}");
    }

    /// **The link goes on a line of its own, and the messages file isn't where that happens.**
    /// Velocity eats the newline a directive ends on, so the vendor's text template writes `click
    /// the button belowhttp://id.../activate-account?token=...`. A `\n` at the end of the text
    /// would reach the mailbox as the two characters `\` and `n`, because Curity doesn't process
    /// escapes in a `messages` file. So the empty line is in the `.txt.vm` templates, and this
    /// checks both: no escape in the messages, and an empty line before the URL in the template.
    #[test]
    fn the_mailed_body_ends_where_the_link_begins() {
        let dir = format!(
            "{}/../../../../components/curity/file-config/main",
            env!("CARGO_MANIFEST_DIR")
        );
        for (messages, template, url) in [
            (
                "verify-account.messages",
                "verify-account.txt.vm",
                "$_activationUrl",
            ),
            ("reset-password.messages", "reset-password.txt.vm", "$url"),
        ] {
            let base = std::fs::read_to_string(format!("{dir}/{messages}"))
                .expect("the base ships with the module");
            let head1 = base
                .lines()
                .find(|l| l.starts_with("email.head1="))
                .unwrap_or_else(|| panic!("{messages} carries a head1"));
            assert!(
                !head1.contains("\\n"),
                "an escape here reaches the mailbox raw: {head1}"
            );
            assert!(
                head1.contains("@BRAND@"),
                "{messages} names its sender: {head1}"
            );

            // The template closes `#message` up against `#define` — so its swallowed newline
            // costs nothing — and puts a blank line between the paragraph and the link.
            let vm = std::fs::read_to_string(format!("{dir}/{template}"))
                .expect("the template ships with the module");
            let body: Vec<&str> = vm
                .lines()
                .skip_while(|l| !l.starts_with("#define($_body)"))
                .collect();
            assert!(body[0].contains("#message("), "closed up: {}", body[0]);
            assert!(
                body[1].trim().is_empty(),
                "a blank line follows: {:?}",
                body[1]
            );
            assert!(
                body.iter().any(|l| l.starts_with(url)),
                "the link stands alone: {body:?}"
            );
        }
    }

    const MESSAGES: &str = "view.username=Email\nview.terms=I agree to the terms, which this server has not yet published.\n";

    /// **The terms are the one contributor's, listed in its order**; a server nobody gives
    /// terms keeps the base's line, and two contributors are refused.
    #[test]
    fn the_registration_terms_are_the_contributor_s() {
        let one = r#"
[legal]
terms = [
  { title = "Privacy Policy", url = "https://legal.example/privacy/" },
  { title = "Terms of Use", url = "https://legal.example/terms/" },
]
"#;
        let out = messages(MESSAGES, &parse(one)).expect("renders");
        assert!(out.contains(
            "view.terms=I agree to the <a href=\"https://legal.example/privacy/\" target=\"_blank\">Privacy Policy</a> and <a href=\"https://legal.example/terms/\" target=\"_blank\">Terms of Use</a>."
        ), "{out}");
        assert!(
            out.contains("view.username=Email"),
            "the rest of the base is kept: {out}"
        );
        assert_eq!(messages(MESSAGES, &parse("")).unwrap(), MESSAGES);
        let two = format!("{one}\n[other]\nterms = [{{ title = \"T\", url = \"https://x/\" }}]\n");
        assert!(
            messages(MESSAGES, &parse(&two))
                .unwrap_err()
                .contains("one agreement")
        );
    }

    /// The email mark defaults to the page's, since most brands have one.
    #[test]
    fn a_brand_without_an_email_mark_uses_its_own() {
        let t = BRAND.replace(
            "theme-css = \":root { --color-spot: #06b6d4; }\"",
            "logo-email = \"data:image/svg+xml;base64,TUFJTA==\"",
        );
        let out = render(&brand_base(), &parse(&t)).expect("renders");
        assert_eq!(out.matches("QUNNRQ==").count(), 1, "the page mark");
        assert_eq!(
            out.matches("TUFJTA==").count(),
            1,
            "and a different one for email"
        );
    }

    /// **A server wears one brand.** Two contributors is a mistake with no merge, so it is
    /// refused by name rather than settled by whichever was read first.
    #[test]
    fn two_systems_may_not_brand_one_server() {
        let twice = format!("{BRAND}{}", BRAND.replace("[acme]", "[other]"));
        let e = render(&brand_base(), &parse(&twice)).unwrap_err();
        assert!(e.contains("one brand"), "{e}");
        assert!(
            e.contains("acme") && e.contains("other"),
            "it names both: {e}"
        );
    }

    /// A base with nowhere to put a mark is a refusal that names the contributor, so a system never
    /// gets the base's logo without noticing.
    #[test]
    fn a_brand_with_nowhere_to_go_is_refused() {
        let e = render("<config>\n</config>", &parse(BRAND)).unwrap_err();
        assert!(e.contains("_configured_logo_path"), "{e}");
        assert!(e.contains("acme"), "it names the contributor: {e}");
    }

    fn registration_base() -> String {
        "<config>
  <authenticators>
    <authenticator>
      <id>default-authenticator</id>
      <html-form xmlns=\"https://curity.se/ns/conf/authenticators/html-form\">
      </html-form>
    </authenticator>
    <authenticator>
      <id>totp1</id>
    </authenticator>
  </authenticators>
  <processing>
    <username-is-email>true</username-is-email>
  </processing>
</config>"
            .to_string()
    }

    const PLAIN_USERNAMES: &str = r#"
[acme]
registration = [{ username-is-email = false }]
"#;

    /// **A username that is not an address is checked at every password form's sign-up**, and
    /// one that is an address is left to the vendor.
    #[test]
    fn plain_usernames_are_held_to_the_local_part_rule() {
        // The floor keeps `totp1` in, which the rule must leave alone.
        let floor = "sign-in-floor = [{ sign-in = \"password-and-authenticator-app\" }]\n";
        let out = render(
            &registration_base(),
            &parse(&format!("{LOCAL_PARTS}{floor}")),
        )
        .expect("renders");
        assert_eq!(
            out.matches("<validation-procedure>username-is-a-local-part</validation-procedure>")
                .count(),
            1,
            "{out}"
        );
        let form = out.find("<id>default-authenticator</id>").unwrap();
        let totp = out.find("<id>totp1</id>").unwrap();
        let guard = out
            .find("<request-subpath>index</request-subpath>")
            .unwrap();
        assert!(
            form < guard && guard < totp,
            "the guard is the password form's, not totp's: {out}"
        );
        let procs = out.find("<procedures>").unwrap();
        assert!(procs < out.find("</processing>").unwrap(), "{out}");
        let script = out[procs..]
            .split("<script>")
            .nth(1)
            .unwrap()
            .split("</script>")
            .next()
            .unwrap();
        let js = String::from_utf8(b64_decode(script).unwrap()).unwrap();
        assert!(js.contains("function result(validationContext)"), "{js}");

        // Plain usernames, and no rule unless the system asks.
        let plain = render(&registration_base(), &parse(PLAIN_USERNAMES)).unwrap();
        assert!(!plain.contains("username-is-a-local-part"), "{plain}");
        let e = render(
            &registration_base(),
            &parse("[x]\nregistration = [{ username-is-email = true, usernames-are-local-parts = true }]\n"),
        )
        .unwrap_err();
        assert!(e.contains("needs `username-is-email = false`"), "{e}");
    }

    const LOCAL_PARTS: &str = r#"
[shop]
registration = [{ username-is-email = false, usernames-are-local-parts = true }]
"#;

    /// The rule against the configuration that ships, so a moved closing tag is found here.
    #[test]
    fn the_shipped_configuration_takes_the_username_rule_at_both_password_forms() {
        let base = std::fs::read_to_string(format!(
            "{}/../../../../components/curity/file-config/main/config.xml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the base ships with the module");
        let out = render(&base, &parse_asking(LOCAL_PARTS)).expect("renders");
        assert_eq!(
            out.matches("<request-subpath>index</request-subpath>")
                .count(),
            2,
            "default-authenticator and html-mfa"
        );
        assert!(out.contains("<username-is-email>false</username-is-email>"));
    }

    /// **A system says whether its usernames are addresses; absent leaves the base alone.**
    #[test]
    fn a_contributed_registration_sets_the_account_shape() {
        let out = render(&registration_base(), &parse(PLAIN_USERNAMES)).expect("renders");
        assert!(
            out.contains("<username-is-email>false</username-is-email>"),
            "the contributor's answer wins: {out}",
        );

        // **Absent is not `false`.** A system that says nothing keeps the base's answer, where the
        // username is the only address a person gives.
        let out = render(&registration_base(), &parse("[other]\n")).expect("renders");
        assert!(
            out.contains("<username-is-email>true</username-is-email>"),
            "no contribution leaves the base standing: {out}",
        );
    }

    /// Two systems may not disagree about what an account is.
    #[test]
    fn two_systems_may_not_shape_one_servers_accounts() {
        let twice = format!(
            "{PLAIN_USERNAMES}{}",
            PLAIN_USERNAMES.replace("[acme]", "[other]")
        );
        let e = render(&registration_base(), &parse(&twice)).unwrap_err();
        assert!(e.contains("one account shape"), "{e}");
        assert!(
            e.contains("acme") && e.contains("other"),
            "it names both: {e}"
        );
    }

    /// A base with nothing to set is a refusal that names the contributor.
    #[test]
    fn a_registration_with_nothing_to_set_is_refused() {
        let e = render("<config>\n</config>", &parse(PLAIN_USERNAMES)).unwrap_err();
        assert!(e.contains("username-is-email"), "{e}");
        assert!(e.contains("acme"), "it names the contributor: {e}");
    }

    fn email_base() -> String {
        concat!(
            "<config>\n",
            "  <facilities>\n",
            "    <services>\n",
            "      <zones>\n",
            "        <default-zone>\n",
            "        </default-zone>\n",
            "      </zones>\n",
            "    </services>\n",
            "  </facilities>\n",
            "  <html-form>\n",
            "  </html-form>\n",
            "  <html-form>\n",
            "  </html-form>\n",
            "  <enable-registration>\n",
            "    <account-verification-method>no-verification</account-verification-method>\n",
            "  </enable-registration>\n",
            "</config>",
        )
        .to_string()
    }

    const VERIFIED_MAIL: &str = r#"
[acme]
email = [{ sender = "no-reply@mail.acme.example", verify-registration = true }]
"#;

    /// **A contributed sender turns mail on**: a provider filled from the link, the zone's
    /// default, a throttled reset on every password form, and verification where asked for.
    #[test]
    fn a_contributed_sender_turns_mail_on() {
        let out = render(&email_base(), &parse(VERIFIED_MAIL)).expect("renders");
        for want in [
            "<smtp-host>$bt{{ config::links.mail.host }}</smtp-host>",
            "<smtp-port>$bt{{ config::links.mail.port }}</smtp-port>",
            "<username>$bt{{ secrets::links.mail.username }}</username>",
            "<password>$bt{{ secrets::links.mail.password }}</password>",
            "<default-sender>no-reply@mail.acme.example</default-sender>",
            "<message-id-domain>mail.acme.example</message-id-domain>",
            "<bucket>default-datasource</bucket>",
            "<account-verification-method>totp-email-verification</account-verification-method>",
        ] {
            assert!(out.contains(want), "missing `{want}`: {out}");
        }
        assert_eq!(
            out.matches("<throttler>password-reset</throttler>").count(),
            2,
            "{out}"
        );
        // Every message the provider sends passes the mail throttler, and activation has its
        // own at the registration form; all three are declared.
        assert!(out.contains("<throttler>email</throttler>"), "{out}");
        assert!(out.contains("<throttler-service>\n      <throttler>activation</throttler>\n    </throttler-service>"), "{out}");
        for id in ["email", "password-reset", "activation"] {
            assert!(out.contains(&format!("<id>{id}</id>")), "{id}: {out}");
        }
        assert_eq!(
            out.matches("<email-provider>default-email-provider</email-provider>")
                .count(),
            2,
            "the zone's default and registration's: {out}",
        );
        assert!(!out.contains("no-verification"), "{out}");
        // Opportunistic until a renderer is given the link's protocol: requiring STARTTLS
        // would refuse the development catcher.
        assert!(
            !out.contains("<tls>") && !out.contains("enable-tls"),
            "{out}"
        );
    }

    /// **A code by default, a link when a system asks for one**: nothing can follow a code by
    /// itself.
    #[test]
    fn verification_is_a_code_unless_a_link_is_asked_for() {
        let method =
            |m: &str| format!("<account-verification-method>{m}</account-verification-method>");
        let code = render(&email_base(), &parse(VERIFIED_MAIL)).expect("renders");
        assert!(code.contains(&method("totp-email-verification")), "{code}");
        assert!(!code.contains(&method("email-verification")), "{code}");
        let linked = VERIFIED_MAIL.replace(
            "verify-registration = true",
            "verify-registration = true, verification = \"link\"",
        );
        let link = render(&email_base(), &parse(&linked)).expect("renders");
        assert!(link.contains(&method("email-verification")), "{link}");
        assert!(!link.contains(&method("totp-email-verification")), "{link}");
    }

    /// **Recovery without verification** is a system's choice, and sign-up then works the
    /// moment an account is created.
    #[test]
    fn mail_without_verification_leaves_registration_alone() {
        let unverified =
            VERIFIED_MAIL.replace("verify-registration = true", "verify-registration = false");
        let out = render(&email_base(), &parse(&unverified)).expect("renders");
        assert!(
            out.contains(
                "<account-verification-method>no-verification</account-verification-method>"
            ),
            "{out}"
        );
        assert!(
            out.contains("<default-sender>no-reply@mail.acme.example</default-sender>"),
            "{out}"
        );
    }

    /// **No sender, no mail**: the base names nobody's, so it is left exactly as it was.
    #[test]
    fn no_sender_leaves_the_base_sending_nothing() {
        let out = render(&email_base(), &parse("[other]\n")).expect("renders");
        assert_eq!(out, email_base());
    }

    #[test]
    fn two_systems_may_not_send_as_one_server() {
        let twice = format!(
            "{VERIFIED_MAIL}{}",
            VERIFIED_MAIL.replace("[acme]", "[other]")
        );
        let e = render(&email_base(), &parse(&twice)).unwrap_err();
        assert!(e.contains("one sender"), "{e}");
        assert!(
            e.contains("acme") && e.contains("other"),
            "it names both: {e}"
        );
    }

    /// A display name or a list would reach Curity as a header it parses its own way.
    #[test]
    fn a_sender_must_be_a_bare_address() {
        for bad in [
            "Acme <no-reply@mail.acme.example>",
            "no-reply",
            "a@b@c.dev",
            "no-reply@localhost",
        ] {
            let c = VERIFIED_MAIL.replace("no-reply@mail.acme.example", bad);
            let e = render(&email_base(), &parse(&c)).unwrap_err();
            assert!(
                e.contains("not an address") && e.contains("acme"),
                "{bad}: {e}"
            );
        }
    }

    /// A base without the anchors a sender needs is a refusal naming the contributor.
    #[test]
    fn a_sender_with_nowhere_to_go_is_refused() {
        let e = render("<config>\n</config>", &parse(VERIFIED_MAIL)).unwrap_err();
        assert!(e.contains("</facilities>") && e.contains("acme"), "{e}");
        let no_registration = email_base().replace(
            "    <account-verification-method>no-verification</account-verification-method>\n",
            "",
        );
        let e = render(&no_registration, &parse(VERIFIED_MAIL)).unwrap_err();
        assert!(e.contains("verified"), "{e}");
    }

    fn idpemail_base() -> String {
        BASE.replace(
            "</config>",
            concat!(
                "  <attributes>\n    <attribute>\n      <name>IDPEmail</name>\n",
                "      <transformation>\n        <value-transformation-procedure>",
                // base64 of: function transform(attributes) { return attributes.subject; }
                "ZnVuY3Rpb24gdHJhbnNmb3JtKGF0dHJpYnV0ZXMpIHsgcmV0dXJuIGF0dHJpYnV0ZXMuc3ViamVjdDsgfQ==",
                "</value-transformation-procedure>\n      </transformation>\n",
                "    </attribute>\n  </attributes>\n",
                "  <service-providers>\n  </service-providers>\n</config>",
            ),
        )
    }

    const QUALIFIED: &str = r#"
[acme]
saml-service-provider = [{ id = "urn:federation:MicrosoftOnline", name = "Microsoft Entra ID", assertion-consumer-service = "https://login.microsoftonline.com/login.srf", subject-domain = "member.acme.example" }]
"#;

    /// **A plain username becomes the address the federation matches on**, and an address is left
    /// alone.
    #[test]
    fn a_subject_domain_qualifies_only_a_bare_subject() {
        let out = render(&idpemail_base(), &parse(QUALIFIED)).expect("renders");
        let js = String::from_utf8(
            b64_decode(
                out.split("<value-transformation-procedure>")
                    .nth(1)
                    .unwrap()
                    .split("</value-transformation-procedure>")
                    .next()
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            js.contains("member.acme.example"),
            "the domain is in the procedure: {js}"
        );
        assert!(
            js.contains("indexOf('@') === -1"),
            "and it only qualifies a subject that has no domain: {js}",
        );
    }

    /// Absent leaves the provider's own transformation exactly as written.
    #[test]
    fn no_subject_domain_leaves_the_transformation_alone() {
        let plain = QUALIFIED.replace(", subject-domain = \"member.acme.example\"", "");
        let out = render(&idpemail_base(), &parse(&plain)).expect("renders");
        assert!(
            out.contains("ZnVuY3Rpb24gdHJhbnNmb3JtKGF0dHJpYnV0ZXMpIHsgcmV0dXJuIGF0dHJpYnV0ZXMuc3ViamVjdDsgfQ=="),
            "untouched: {out}",
        );
    }

    /// **One attribute, so one domain.** Two parties asking for different ones is refused
    /// rather than merged, because the configuration has one place to put the answer.
    #[test]
    fn two_parties_may_not_ask_for_different_subject_domains() {
        let other = QUALIFIED
            .replace("[acme]", "[other]")
            .replace("member.acme.example", "example.test")
            .replace("urn:federation:MicrosoftOnline", "urn:other");
        let e = render(&idpemail_base(), &parse(&format!("{QUALIFIED}{other}"))).unwrap_err();
        assert!(e.contains("one subject domain"), "{e}");
        assert!(
            e.contains("member.acme.example") && e.contains("example.test"),
            "names both: {e}"
        );
    }

    const ENTRA: &str = r#"
[acme-entra]
saml-service-provider = [{ id = "urn:federation:MicrosoftOnline", name = "Microsoft Entra ID", assertion-consumer-service = "https://login.microsoftonline.com/login.srf", attributes = ["IDPEmail", "http://schemas.microsoft.com/claims/authnmethodsreferences"], nameid-format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", sign-in = "password-and-authenticator-app" }]
"#;

    /// **What Entra as a contributed party renders**, line for line.
    #[test]
    fn what_entra_as_a_party_renders() {
        let out = render(&saml_base(), &parse(ENTRA)).expect("renders");
        let held = [
            "<service-provider>",
            "  <id>urn:federation:MicrosoftOnline</id>",
            "  <service-provider-name>Microsoft Entra ID</service-provider-name>",
            "  <assertion>",
            "    <audience>urn:federation:MicrosoftOnline</audience>",
            "    <attributes>",
            "      <attribute>IDPEmail</attribute>",
            "      <attribute>http://schemas.microsoft.com/claims/authnmethodsreferences</attribute>",
            "    </attributes>",
            "  </assertion>",
            "  <user-authentication>",
            "    <allowed-authenticators>html-mfa</allowed-authenticators>",
            "  </user-authentication>",
            "  <request-bindings>",
            "    <post/>",
            "  </request-bindings>",
            "  <nameid>",
            "    <format>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</format>",
            "  </nameid>",
            "  <assertion-consumer-service>",
            "    <index>0</index>",
            "    <url>https://login.microsoftonline.com/login.srf</url>",
            "    <protocol-binding>urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST</protocol-binding>",
            "  </assertion-consumer-service>",
            "</service-provider>",
        ];
        let at = out
            .find("<service-provider>")
            .expect("the party is rendered");
        let got: Vec<&str> = out[at..].lines().take(held.len()).collect();
        let want: Vec<String> = held
            .iter()
            .enumerate()
            .map(|(n, l)| {
                if n == 0 {
                    l.to_string()
                } else {
                    format!("    {l}")
                }
            })
            .collect();
        assert_eq!(got, want);
        assert!(out.find("</service-providers>").unwrap() > at);
    }

    #[test]
    fn a_party_asking_for_an_undeclared_attribute_is_refused() {
        let t = ENTRA.replace("\"IDPEmail\"", "\"mail\"");
        let e = render(&saml_base(), &parse(&t)).unwrap_err();
        assert!(e.contains("attribute `mail`, which the provider"), "{e}");
    }

    #[test]
    fn a_party_the_provider_holds_or_two_contributors_claim_is_refused() {
        let held = saml_base().replace(
            "  <service-providers>\n",
            "  <service-providers>\n    <service-provider>\n      <id>urn:federation:MicrosoftOnline</id>\n    </service-provider>\n",
        );
        assert!(
            render(&held, &parse(ENTRA))
                .unwrap_err()
                .contains("already declared")
        );
        let twice = format!("{ENTRA}{}", ENTRA.replace("[acme-entra]", "[other]"));
        assert!(
            render(&saml_base(), &parse(&twice))
                .unwrap_err()
                .contains("contributed by `")
        );
    }

    #[test]
    fn a_party_answered_over_plain_http_is_refused() {
        let t = ENTRA.replace(
            "https://login.microsoftonline.com",
            "http://login.microsoftonline.com",
        );
        assert!(
            render(&saml_base(), &parse(&t))
                .unwrap_err()
                .contains("over https")
        );
    }

    #[test]
    fn a_party_needs_the_base_to_carry_a_saml_profile() {
        let base = saml_base().replace("  <service-providers>\n  </service-providers>\n", "");
        let e = render(&base, &parse(ENTRA)).unwrap_err();
        assert!(e.contains("`</service-providers>` 0 time(s)"), "{e}");
    }

    /// The base with the token service's scopes, as `config.xml` carries them.
    fn scoped_base() -> String {
        BASE.replace(
            "</config>",
            "  <scopes>\n    <scope>\n      <id>admin</id>\n    </scope>\n    \
             <default-scope-claim>roles</default-scope-claim>\n  </scopes>\n</config>",
        )
    }

    #[test]
    fn a_scope_lands_in_the_scopes_with_its_description() {
        let t = "[acme]\nscope = [{ id = \"staff\", description = \"Acme staff\" }]\n";
        let base = scoped_base();
        let out = render(&base, &parse(t)).expect("renders");
        let at = out.find("<id>staff</id>").expect("the scope is rendered");
        assert!(at > out.find("<scopes>").unwrap() && at < out.find("</scopes>").unwrap());
        assert!(out.contains("<description>Acme staff</description>"));
        assert!(out.contains("contributed by `acme`"));
    }

    #[test]
    fn a_scope_the_provider_holds_is_refused() {
        let t = "[acme]\nscope = [{ id = \"admin\" }]\n";
        let e = render(&scoped_base(), &parse(t)).unwrap_err();
        assert!(e.contains("scope `admin` is already declared"), "{e}");
    }

    #[test]
    fn two_contributors_claiming_one_scope_are_refused() {
        let t = "[a]\nscope = [{ id = \"staff\" }]\n[b]\nscope = [{ id = \"staff\" }]\n";
        let e = render(&scoped_base(), &parse(t)).unwrap_err();
        assert!(e.contains("scope `staff` is contributed by `a` too"), "{e}");
    }

    #[test]
    fn a_scope_needs_the_base_to_carry_scopes() {
        let t = "[acme]\nscope = [{ id = \"staff\" }]\n";
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("`</scopes>` 0 time(s)"), "{e}");
    }

    /// Nobody asks for an authenticator app here, so its login goes. Every other line stays.
    #[test]
    fn nothing_contributed_leaves_the_rest_of_the_base_unchanged() {
        let login = "    <authenticator>\n      <id>html-mfa</id>\n    </authenticator>\n";
        assert_eq!(BASE.matches(login).count(), 1);
        assert_eq!(
            render(BASE, &BTreeMap::new()).unwrap(),
            BASE.replace(login, "")
        );
    }

    /// What each part leaves in the file, as Curity's own elements and the ids of the base.
    const APP: [&str; 5] = [
        "<opt-in-mfa ",
        "<totp ",
        "html-mfa",
        "require-mfa",
        "<id>recovery-code</id>",
    ];
    const SAML: [&str; 2] = ["profile/saml-idp", "saml-sso"];
    const ACCOUNT_API: [&str; 3] = [
        "profile/user-management",
        "um-graphql",
        "<id>group-authz</id>",
    ];

    /// The shipped base with these contributions, without its comments, and with its elements
    /// opened and closed in order.
    fn shipped(t: &str) -> String {
        let out = uncommented(&render(&shipped_base(), &parse(t)).expect("renders")).join("\n");
        let mut open: Vec<&str> = Vec::new();
        for tag in out.split('<').skip(1).map(|t| t.split('>').next().unwrap()) {
            match tag.strip_prefix('/') {
                Some(name) => assert_eq!(open.pop(), Some(name), "closed out of order"),
                None if tag.ends_with('/') || tag.starts_with('?') => {}
                None => open.push(tag.split_whitespace().next().unwrap()),
            }
        }
        assert!(open.is_empty(), "left open: {open:?}");
        out
    }

    fn holds(out: &str, part: &[&str]) -> bool {
        let found = part.iter().filter(|p| out.contains(**p)).count();
        assert!(
            found == 0 || found == part.len(),
            "half of {part:?} is there"
        );
        found > 0
    }

    /// **A part of the base is there only where a system asks for it**, each one for itself.
    #[test]
    fn the_configuration_holds_only_what_is_asked_for() {
        let client = |more: &str| {
            format!(
                "[pages]\noauth-client = [{{ id = \"web\", authentication = \"secret\", redirect-uris = [\"http://p/\"], capabilities = [\"code\"]{more} }}]\n"
            )
        };
        let app = ", sign-in = \"password-and-authenticator-app\"";
        let service = |more: &str| {
            format!(
                "saml-service-provider = [{{ id = \"https://sp.example\", name = \"Example\", assertion-consumer-service = \"https://sp.example/acs\"{more} }}]\n"
            )
        };
        let mail = "email = [{ sender = \"no-reply@example.com\", verify-registration = true }]\n";
        for (asked, contributions, parts) in [
            ("nothing", String::new(), [false, false, false]),
            (
                "a page and mail",
                client(", scopes = [\"openid\", \"profile\"]") + mail,
                [false, false, false],
            ),
            (
                "an account id as the subject",
                client("") + "subject = [{ value = \"account-id\" }]\n",
                [false, false, false],
            ),
            (
                "deletion without the api",
                client("") + "account-deletion = [{ allowed = true }]\n",
                [false, false, false],
            ),
            ("a client with the app", client(app), [true, false, false]),
            (
                "a floor",
                client("") + "sign-in-floor = [{ sign-in = \"password-and-authenticator-app\" }]\n",
                [true, false, false],
            ),
            (
                "a saml service",
                client("") + &service(""),
                [false, true, false],
            ),
            (
                "a saml service with the app",
                client("") + &service(app),
                [true, true, false],
            ),
            (
                "the account api",
                client(", scopes = [\"openid\", \"admin\", \"user_management_admin\"]"),
                [false, false, true],
            ),
            ("everything", ASKS_FOR_ALL.to_string(), [true, true, true]),
        ] {
            let out = shipped(&contributions);
            assert_eq!(
                [
                    holds(&out, &APP),
                    holds(&out, &SAML),
                    holds(&out, &ACCOUNT_API)
                ],
                parts,
                "{asked}"
            );
            // The rest of the server is there whatever was asked for.
            for kept in [
                "<id>default-authenticator</id>",
                "<id>token-service</id>",
                "<id>default-account-manager</id>",
                "<endpoints>token-service-token</endpoints>",
            ] {
                assert!(out.contains(kept), "{asked}: {kept}");
            }
        }
    }

    /// Everything asked for is the base with its parts as they were written.
    #[test]
    fn a_part_that_is_asked_for_is_left_as_it_is() {
        let base = shipped_base();
        let out = render(&base, &parse_asking("")).expect("renders");
        for (id, tag) in [
            ("<id>require-mfa</id>", "authentication-action"),
            ("<id>totp1</id>", "authenticator"),
            ("<id>recovery-code</id>", "throttler"),
            ("<id>user-management</id>", "profile"),
            ("<id>group-authz</id>", "authorization-manager"),
        ] {
            assert_eq!(block_of(&out, id, tag), block_of(&base, id, tag), "{id}");
        }
    }

    #[test]
    fn a_token_handler_may_not_use_another_contributors_client() {
        let t = r#"
[a]
oauth-client = [{ id = "web", authentication = "secret", redirect-uris = ["http://p/"], capabilities = ["code"] }]
encryption-key = [{ id = "k", curve = "P-256", site = "web" }]
[b]
token-handler = [{ id = "th", spa-base-url = "http://p", internal-client = "web", proxy-keystore = "k", proxy-type = "kong" }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("`b` does not contribute"), "{e}");
    }

    #[test]
    fn an_id_the_provider_already_holds_is_refused() {
        let t = GATEWAY.replace("id = \"th-web\"", "id = \"token-handler\"");
        let e = render(BASE, &parse(&t)).unwrap_err();
        assert!(e.contains("already declared"), "{e}");
    }

    #[test]
    fn two_contributors_claiming_one_id_are_refused() {
        let t = format!(
            "{GATEWAY}\n[other]\noauth-client = [{{ id = \"web\", authentication = \"secret\", \
             redirect-uris = [\"http://q/\"], capabilities = [\"code\"] }}]\n"
        );
        let e = render(BASE, &parse(&t)).unwrap_err();
        assert!(
            e.contains("contributed by `other` too")
                || e.contains("contributed by `gateway-proxy` too"),
            "{e}"
        );
    }

    #[test]
    fn a_public_client_without_a_proof_key_is_refused() {
        let t = r#"
[x]
oauth-client = [{ id = "seat", authentication = "none", redirect-uris = ["http://127.0.0.1/cb"], capabilities = ["code"] }]
"#;
        let e = render(BASE, &parse(t)).unwrap_err();
        assert!(e.contains("must require a proof key"), "{e}");
    }

    #[test]
    fn a_token_handlers_client_has_exactly_one_redirect_uri() {
        let t = GATEWAY.replace(r#"["http://p/"]"#, r#"["http://p/", "http://p/cb"]"#);
        let e = render(BASE, &parse(&t)).unwrap_err();
        assert!(e.contains("exactly one"), "{e}");
    }

    #[test]
    fn an_unknown_field_is_refused_by_name() {
        let e: Result<BTreeMap<String, Contribution>, _> = toml::from_str(
            "[x]\noauth-client = [{ id = \"a\", authentication = \"secret\", scope = [] }]\n",
        );
        assert!(e.unwrap_err().to_string().contains("scope"));
    }

    #[test]
    fn values_are_escaped() {
        let t = GATEWAY.replace("http://p\"", "http://p?a=1&b=2\"");
        let out = render(BASE, &parse(&t)).unwrap();
        assert!(out.contains("http://p?a=1&amp;b=2"));
    }

    #[test]
    fn an_authentication_redirect_adds_its_origin_and_may_claim_the_logout() {
        let t = format!(
            "{GATEWAY}authentication-redirect = [{{ origin = \"http://p\", default-logout = true }}]\n"
        );
        let out = render(BASE, &parse(&t)).unwrap();
        let w = out.find("<redirect-url-whitelist>").unwrap();
        let end = out.find("</redirect-url-whitelist>").unwrap();
        assert!(out[w..end].contains("<url>http://p</url>"));
        assert!(out[w..end].contains("<url>http://p/*</url>"));
        assert!(out[end..].contains("<logout-redirect-url>http://p</logout-redirect-url>"));
    }

    #[test]
    fn two_claims_on_the_default_logout_are_refused() {
        let t = format!(
            "{GATEWAY}authentication-redirect = [{{ origin = \"http://p\", default-logout = true }}]\n\
             [other]\nauthentication-redirect = [{{ origin = \"http://q\", default-logout = true }}]\n"
        );
        assert!(render(BASE, &parse(&t)).unwrap_err().contains("claim it"));
    }

    /// **A base that runs no token handler renders without one** — and a token handler
    /// contributed to it is refused rather than dropped.
    #[test]
    fn a_base_without_an_apps_service_takes_clients_but_no_token_handler() {
        let base = BASE.replace(
            "  <applications>\n    <application>\n      <id>token-handler</id>\n    </application>\n  </applications>\n",
            "",
        );
        assert!(!base.contains("</applications>"));
        let clients_only = parse(
            r#"
[shop-web]
oauth-client = [{ id = "web", authentication = "secret", redirect-uris = ["http://p/"], capabilities = ["code"] }]
"#,
        );
        let out = render(&base, &clients_only).unwrap();
        assert!(out.contains("<id>web</id>"));
        assert!(
            render(&base, &parse(GATEWAY))
                .unwrap_err()
                .contains("</applications>")
        );
    }

    /// The module's own `config.xml`, the base every system renders.
    const REAL_BASE: &str =
        include_str!("../../../../../components/curity/file-config/main/config.xml");

    /// A sender, Entra at the base's own door, and Entra again at the confirmed-address door for
    /// `acme.example`.
    const TWO_DOORS: &str = r#"
[acme]
email = [{ sender = "no-reply@mail.acme.example", verify-registration = true }]
saml-service-provider = [
  { id = "urn:federation:MicrosoftOnline", name = "Microsoft Entra ID", assertion-consumer-service = "https://login.microsoftonline.com/login.srf", attributes = ["IDPEmail", "http://schemas.microsoft.com/claims/authnmethodsreferences"], nameid-format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", sign-in = "password-and-authenticator-app", subject-domain = "member.acme.example" },
  { id = "urn:federation:MicrosoftOnline", name = "Microsoft Entra ID (acme.example)", assertion-consumer-service = "https://login.microsoftonline.com/login.srf", attributes = ["IDPEmail", "http://schemas.microsoft.com/claims/authnmethodsreferences"], nameid-format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", sign-in = "password-and-authenticator-app", confirmed-address = "acme.example" },
]
"#;

    /// The `<tag>` block around the first line equal to `marker`.
    fn block_of<'a>(out: &'a str, marker: &str, tag: &str) -> &'a str {
        let at = out.find(marker).unwrap_or_else(|| panic!("no `{marker}`"));
        let start = out[..at].rfind(&format!("<{tag}>\n")).expect("opened");
        // The closing tag on a line of its own, not one inside a leaf of the same name.
        let mut end = at;
        for line in out[at..].split_inclusive('\n') {
            if line.trim() == format!("</{tag}>") {
                break;
            }
            end += line.len();
        }
        &out[start..end]
    }

    fn logins(block: &str) -> Vec<&str> {
        block
            .lines()
            .filter_map(|l| {
                l.trim()
                    .strip_prefix("<login>")
                    .and_then(|l| l.strip_suffix("</login>"))
            })
            .collect()
    }

    /// **A party naming `confirmed-address` gets a door of its own**: a second SAML profile at
    /// `/saml/sso/<domain>`, served beside `saml-sso`, whose party signs in with a copy of
    /// `html-mfa` that checks the account's address after the second factor.
    #[test]
    fn a_confirmed_address_party_gets_a_door_of_its_own() {
        let out = render(REAL_BASE, &parse(TWO_DOORS)).expect("renders");
        assert_eq!(
            out.matches("<id>urn:federation:MicrosoftOnline</id>")
                .count(),
            2,
            "Entra at both doors"
        );
        for want in [
            "<id>saml-idp-acme-example</id>",
            "<id>saml-sso-acme-example</id>",
            "<uri>/saml/sso/acme.example</uri>",
            "<endpoints>saml-sso-acme-example</endpoints>",
        ] {
            assert_eq!(out.matches(want).count(), 1, "one `{want}`");
        }
        // The authenticator, and the condition that names it as the second factor.
        assert_eq!(out.matches("<id>address-code</id>").count(), 2);
        let door = block_of(&out, "<id>saml-idp-acme-example</id>", "profile");
        assert!(
            door.contains("<allowed-authenticators>html-mfa-acme-example</allowed-authenticators>"),
            "{door}"
        );
        assert!(
            !door.contains("<allowed-authenticators>html-mfa</allowed-authenticators>"),
            "{door}"
        );
        assert_eq!(
            door.matches("<!--").count(),
            door.matches("<!-- contributed by").count(),
            "the base's comments are not copied"
        );
        let member = block_of(&out, "<id>saml-idp</id>", "profile");
        assert!(member.contains("<allowed-authenticators>html-mfa</allowed-authenticators>"));
        assert!(
            !member.contains("html-mfa-acme-example"),
            "the member door keeps its own login"
        );
        assert!(!member.contains("<uri>/saml/sso/acme.example</uri>"));

        let login = block_of(&out, "<id>html-mfa-acme-example</id>", "authenticator");
        assert_eq!(
            logins(login),
            [
                "username-lookup",
                "subject-to-stored-username",
                "post-reset-confirm-assess",
                "post-reset-confirm-record",
                "post-reset-confirm-lookup",
                "require-mfa",
                "confirmed-address-assess-acme-example",
                "confirmed-address-refuse",
                "confirmed-address-code",
                "confirmed-address-record",
                "confirmed-address-lookup",
                "confirmed-address-subject",
            ]
        );
        assert!(login.contains("<authentication-context-class-reference>http://schemas.microsoft.com/claims/multipleauthn</authentication-context-class-reference>"));
        let mfa = block_of(&out, "<id>html-mfa</id>", "authenticator");
        assert_eq!(
            logins(mfa),
            [
                "username-lookup",
                "subject-to-stored-username",
                "post-reset-confirm-assess",
                "post-reset-confirm-record",
                "post-reset-confirm-lookup",
                "require-mfa",
            ],
            "html-mfa unchanged"
        );

        let code = block_of(
            &out,
            "<id>confirmed-address-code</id>",
            "authentication-action",
        );
        assert!(code.contains("<allow-authentication-with-sso-for-second-factor>false</allow-authentication-with-sso-for-second-factor>"));
        assert!(code.contains("<attribute-name>addressUnconfirmed</attribute-name>"));
        let record = block_of(
            &out,
            "<id>confirmed-address-record</id>",
            "authentication-action",
        );
        assert!(record.contains("<target-attribute-path>confirmedAddress</target-attribute-path>"));

        let script = |id: &str| {
            // The procedure, not the action of the same id that names it.
            let at = out
                .find("<transformation-procedure>\n")
                .expect("procedures");
            let p = &out[at..][out[at..].find(&format!("<id>{id}</id>")).expect("declared")..];
            let b = p
                .split("<script>")
                .nth(1)
                .unwrap()
                .split("</script>")
                .next()
                .unwrap();
            String::from_utf8(b64_decode(b).unwrap()).unwrap()
        };
        assert!(
            script("confirmed-address-assess-acme-example")
                .contains("var domain = \"acme.example\";")
        );
        assert!(script("confirmed-address-subject").contains("a.subject = confirmed;"));
    }

    /// **The base's own door renders exactly as it did without a second door**, so sign-ins there
    /// don't change when one is added.
    #[test]
    fn a_second_door_leaves_the_member_door_as_it_was() {
        let one = TWO_DOORS.split("\n  { id = \"urn:federation:MicrosoftOnline\", name = \"Microsoft Entra ID (acme.example)\"")
            .next()
            .unwrap()
            .to_string()
            + "\n]\n";
        let before = render(REAL_BASE, &parse(&one)).expect("renders");
        let after = render(REAL_BASE, &parse(TWO_DOORS)).expect("renders");
        assert!(!before.contains("saml-idp-acme-example"));
        for (marker, tag) in [
            ("<id>saml-idp</id>", "profile"),
            ("<id>html-mfa</id>", "authenticator"),
        ] {
            assert_eq!(
                block_of(&before, marker, tag),
                block_of(&after, marker, tag),
                "{marker}"
            );
        }
    }

    /// **What a door refuses to be built from**: a username-built address, a password-only
    /// login, a name that is no domain, and a server that sends no mail.
    #[test]
    fn a_door_refuses_what_would_weaken_it() {
        let door = |extra: &str, mail: bool| {
            format!(
                "[acme]\n{}saml-service-provider = [{{ id = \"urn:federation:MicrosoftOnline\", name = \"Entra\", assertion-consumer-service = \"https://login.microsoftonline.com/login.srf\", attributes = [\"IDPEmail\"], {extra} }}]\n",
                if mail {
                    "email = [{ sender = \"no-reply@mail.acme.example\", verify-registration = true }]\n"
                } else {
                    ""
                }
            )
        };
        let mfa = "sign-in = \"password-and-authenticator-app\"";
        for (t, says) in [
            (
                door(
                    &format!(
                        "{mfa}, confirmed-address = \"acme.example\", subject-domain = \"member.acme.example\""
                    ),
                    true,
                ),
                "names both",
            ),
            (
                door(
                    "sign-in = \"password\", confirmed-address = \"acme.example\"",
                    true,
                ),
                "must sign in with",
            ),
            (
                door(
                    &format!("{mfa}, confirmed-address = \"Acme.example\""),
                    true,
                ),
                "not a lowercase domain",
            ),
            (
                door(&format!("{mfa}, confirmed-address = \"localhost\""), true),
                "not a lowercase domain",
            ),
            (
                door(
                    &format!("{mfa}, confirmed-address = \"acme.example\""),
                    false,
                ),
                "sends no mail",
            ),
        ] {
            let e = render(REAL_BASE, &parse(&t)).unwrap_err();
            assert!(e.contains(says), "`{says}` in: {e}");
        }
        let twice = TWO_DOORS
            .replace(
                "name = \"Microsoft Entra ID\",",
                "name = \"Microsoft Entra ID\", confirmed-address = \"acme.example\",",
            )
            .replace(", subject-domain = \"member.acme.example\"", "");
        assert!(
            render(REAL_BASE, &parse(&twice))
                .unwrap_err()
                .contains("contributed by")
        );
    }

    #[test]
    fn machine_principal_public_key_client_and_colon_scopes_render_and_refuse_private_jwk() {
        let valid_toml = r#"
[jobs-api]
scope = [
  { id = "pipeline:configure", description = "Configure deploy pipeline" },
  { id = "pipeline:approve", description = "Approve deploy pipeline" },
  { id = "pipeline:push", description = "Push to deploy pipeline" },
  { id = "deploy-operator", description = "Operate deploy pipeline" },
]
oauth-client = [
  { id = "jobs", authentication = "public-key", public-key-jwk = '{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}', audience = "shop", scopes = ["pipeline:configure", "pipeline:approve", "pipeline:push", "deploy-operator"], capabilities = ["client-credentials"] },
]
"#;
        let out = render(REAL_BASE, &parse(valid_toml)).expect("public-key machine client renders");
        assert!(out.contains("<id>jobs</id>"));
        let expected_jwks = b64_encode(
            r#"{"keys":[{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"#
                .as_bytes(),
        );
        assert!(
            out.contains(&format!("<jwks>{expected_jwks}</jwks>")),
            "expected base64-encoded <jwks> on client, not <asymmetric-key> leafref: {out}"
        );
        assert!(!out.contains("<asymmetric-key>"));
        assert!(out.contains("<scope>pipeline:configure</scope>"));
        assert!(out.contains("<scope>pipeline:approve</scope>"));
        assert!(out.contains("<scope>pipeline:push</scope>"));
        assert!(out.contains("<scope>deploy-operator</scope>"));

        let private_jwk_toml = valid_toml.replace(
            r#""y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM""#,
            r#""y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","d":"secret-private-scalar""#,
        );
        let err = render(REAL_BASE, &parse(&private_jwk_toml)).unwrap_err();
        assert!(err.contains("private key material"), "{err}");

        let symmetric_jwk_toml = valid_toml.replace(
            r#"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}"#,
            r#"{"kty":"oct","k":"symmetric-secret"}"#,
        );
        let err = render(REAL_BASE, &parse(&symmetric_jwk_toml)).unwrap_err();
        assert!(err.contains("symmetric key"), "{err}");
    }

    /// Google Cloud Identity as a party for `member.acme.example`.
    const GOOGLE_DOOR: &str = r#"
[acme]
saml-service-provider = [
  { id = "https://accounts.google.com/samlrp/01abcdefghijklm", name = "Google Cloud Identity (member.acme.example)", assertion-consumer-service = "https://accounts.google.com/samlrp/01abcdefghijklm/acs", sign-in = "password-and-authenticator-app", nameid-domain = "member.acme.example" },
]
"#;

    /// A party that asks for its own door with `nameid-domain` gets a SAML profile at
    /// `/saml/sso/member.acme.example`, whose NameID is `<subject>@member.acme.example` for a bare
    /// subject and the subject unchanged when it contains `@`, behind the party's sign-in. The base
    /// profile is unchanged.
    #[test]
    fn door_asserts_qualified_nameid() {
        let base_only = render(REAL_BASE, &parse_asking("")).expect("base renders");
        let out = render(REAL_BASE, &parse_asking(GOOGLE_DOOR)).expect("google door renders");

        for want in [
            "<id>saml-idp-member-acme-example</id>",
            "<id>saml-sso-member-acme-example</id>",
            "<uri>/saml/sso/member.acme.example</uri>",
            "<endpoints>saml-sso-member-acme-example</endpoints>",
        ] {
            assert_eq!(out.matches(want).count(), 1, "expected one `{want}`");
        }

        let door = block_of(&out, "<id>saml-idp-member-acme-example</id>", "profile");
        assert!(
            door.contains("<expose-metadata/>"),
            "exposes metadata at /saml/sso/member.acme.example/metadata: {door}"
        );
        assert!(
            door.contains("<signing-keystore-id>default-signing-key</signing-keystore-id>"),
            "signs with base signing key: {door}"
        );
        assert!(
            door.contains("<id>https://accounts.google.com/samlrp/01abcdefghijklm</id>"),
            "{door}"
        );
        assert!(
            door.contains("<url>https://accounts.google.com/samlrp/01abcdefghijklm/acs</url>"),
            "{door}"
        );
        assert!(door.contains("<protocol-binding>urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST</protocol-binding>"), "{door}");
        assert!(
            door.contains(
                "<allowed-authenticators>html-mfa-member-acme-example</allowed-authenticators>"
            ),
            "{door}"
        );
        assert!(
            !door.contains("<allowed-authenticators>html-mfa</allowed-authenticators>"),
            "{door}"
        );

        // The door's login runs behind the party's sign-in (`html-mfa`), qualifying the subject last.
        let login = block_of(
            &out,
            "<id>html-mfa-member-acme-example</id>",
            "authenticator",
        );
        assert_eq!(
            logins(login),
            [
                "username-lookup",
                "subject-to-stored-username",
                "post-reset-confirm-assess",
                "post-reset-confirm-record",
                "post-reset-confirm-lookup",
                "require-mfa",
                "qualify-subject-member-acme-example",
            ]
        );
        let action = block_of(
            &out,
            "<id>qualify-subject-member-acme-example</id>",
            "authentication-action",
        );
        assert!(
            action.contains("<attributes-location>subject-attributes</attributes-location>"),
            "{action}"
        );
        assert!(action.contains("<transformation-procedure>qualify-subject-member-acme-example</transformation-procedure>"), "{action}");

        let at = out
            .find("<transformation-procedure>\n")
            .expect("procedures");
        let p = &out[at..][out[at..]
            .find("<id>qualify-subject-member-acme-example</id>")
            .expect("procedure declared")..];
        let b64 = p
            .split("<script>")
            .nth(1)
            .unwrap()
            .split("</script>")
            .next()
            .unwrap();
        let js = String::from_utf8(b64_decode(b64).unwrap()).unwrap();
        assert!(
            js.contains(r#"var domain = "member.acme.example";"#),
            "{js}"
        );
        assert!(
            js.contains(r#"attributes.subject = subject.indexOf("@") === -1 ? subject + "@" + domain : subject;"#),
            "qualifies a bare subject and passes one containing @ through unchanged: {js}"
        );

        // And the base profile and base `html-mfa` authenticator are unchanged.
        for (marker, tag) in [
            ("<id>saml-idp</id>", "profile"),
            ("<id>html-mfa</id>", "authenticator"),
        ] {
            assert_eq!(
                block_of(&base_only, marker, tag),
                block_of(&out, marker, tag),
                "{marker} unchanged"
            );
        }

        // A party choosing `sign-in = "password"` gets a copy of `default-authenticator`.
        let password_door = GOOGLE_DOOR.replace("password-and-authenticator-app", "password");
        let pw_out = render(REAL_BASE, &parse(&password_door)).expect("password door renders");
        let pw_login = block_of(
            &pw_out,
            "<id>default-authenticator-member-acme-example</id>",
            "authenticator",
        );
        assert_eq!(
            logins(pw_login),
            [
                "username-lookup",
                "subject-to-stored-username",
                "post-reset-confirm-assess",
                "post-reset-confirm-record",
                "post-reset-confirm-lookup",
                "qualify-subject-member-acme-example",
            ]
        );
    }

    /// That door takes AuthnRequests by HTTP-Redirect and by HTTP-POST, while the base profile
    /// takes HTTP-POST only.
    #[test]
    fn door_accepts_redirect_binding() {
        let out = render(REAL_BASE, &parse(GOOGLE_DOOR)).expect("google door renders");
        let door = block_of(&out, "<id>saml-idp-member-acme-example</id>", "profile");
        let sp = block_of(
            door,
            "<id>https://accounts.google.com/samlrp/01abcdefghijklm</id>",
            "service-provider",
        );

        // Both the door profile's own `<request-bindings>` and the party's `<request-bindings>`
        // enable `<redirect/>` followed by `<post/>` (YANG order).
        assert_eq!(
            door.matches("<request-bindings>\n            <redirect/>\n            <post/>\n          </request-bindings>").count(),
            1,
            "door profile request-bindings: {door}"
        );
        assert_eq!(
            sp.matches("<request-bindings>\n                <redirect/>\n                <post/>\n              </request-bindings>").count(),
            1,
            "party request-bindings: {sp}"
        );

        // The base `saml-idp` profile accepts HTTP-POST only.
        let base_profile = block_of(&out, "<id>saml-idp</id>", "profile");
        assert!(
            !base_profile.contains("<redirect/>"),
            "base profile keeps HTTP-POST only: {base_profile}"
        );
        assert!(
            base_profile
                .contains("<request-bindings>\n            <post/>\n          </request-bindings>"),
            "{base_profile}"
        );

        // Refuses invalid domain names and conflicting door settings.
        for (extra, says) in [
            (
                "nameid-domain = \"Member.acme.example\"",
                "not a lowercase domain",
            ),
            ("nameid-domain = \"localhost\"", "not a lowercase domain"),
            (
                "nameid-domain = \"member.acme.example\", subject-domain = \"member.acme.example\"",
                "names both",
            ),
            (
                "nameid-domain = \"acme.example\", confirmed-address = \"acme.example\"",
                "names both",
            ),
        ] {
            let bad = GOOGLE_DOOR.replace("nameid-domain = \"member.acme.example\"", extra);
            let e = render(REAL_BASE, &parse(&bad)).unwrap_err();
            assert!(e.contains(says), "`{says}` in: {e}");
        }
        let collision = format!(
            "{TWO_DOORS}\n{}",
            GOOGLE_DOOR
                .replace("[acme]", "[google]")
                .replace("member.acme.example", "acme.example")
        );
        let e = render(REAL_BASE, &parse(&collision)).unwrap_err();
        assert!(e.contains("already a confirmed-address door"), "{e}");
    }

    /// A server with Entra at the base's door and at a confirmed-address door renders the same with
    /// and without the step that makes `nameid-domain` doors, and adding a Google door beside them
    /// leaves both profiles and their authenticators as they were, byte for byte.
    #[test]
    fn existing_parties_render_unchanged() {
        let current =
            render(REAL_BASE, &parse(TWO_DOORS)).expect("current acme contributions render");
        assert!(!current.contains("saml-idp-member-acme-example"));
        assert!(!current.contains("qualify-subject-"));
        assert!(!current.contains("<redirect/>"));

        // The same contributions, rendered without `nameid_domain_doors`, give the same bytes.
        let floor = floor(&parse(TWO_DOORS));
        assert_eq!(
            nameid_domain_doors(REAL_BASE, &current, &parse(TWO_DOORS), floor).unwrap(),
            current,
            "existing contributions are byte-identical"
        );

        // With the Google door beside them, both the base `saml-idp` profile and the
        // `saml-idp-acme-example` door are the same, byte for byte, as in `current`.
        let three_doors = TWO_DOORS.replace(
            "confirmed-address = \"acme.example\" },\n]",
            "confirmed-address = \"acme.example\" },\n  { id = \"https://accounts.google.com/samlrp/01abcdefghijklm\", name = \"Google Cloud Identity (member.acme.example)\", assertion-consumer-service = \"https://accounts.google.com/samlrp/01abcdefghijklm/acs\", sign-in = \"password-and-authenticator-app\", nameid-domain = \"member.acme.example\" },\n]",
        );
        let with_google =
            render(REAL_BASE, &parse(&three_doors)).expect("all three parties render");
        for (marker, tag) in [
            ("<id>saml-idp</id>", "profile"),
            ("<id>saml-idp-acme-example</id>", "profile"),
            ("<id>html-mfa</id>", "authenticator"),
            ("<id>html-mfa-acme-example</id>", "authenticator"),
        ] {
            assert_eq!(
                block_of(&current, marker, tag),
                block_of(&with_google, marker, tag),
                "{marker} is byte-identical when the Google door is added"
            );
        }
    }

    /// A `nameid-domain` door that asks for `https-issuer = true` on an `http://` `<base-url>` gets
    /// `https://<host>/saml/sso/<domain>/metadata` as its `<issuer-override>` and takes both Entra
    /// and Google as parties, while `<base-url>` and the other doors render unchanged.
    #[test]
    fn nameid_door_https_issuer_renders() {
        let local_base = REAL_BASE.replace(
            "<base-url>$bt{{ config::self.oauth.protocol }}://$bt{{ config::self.oauth.host }}</base-url>",
            "<base-url>http://id.acme.localhost</base-url>",
        );
        let existing_three = TWO_DOORS.replace(
            "confirmed-address = \"acme.example\" },\n]",
            "confirmed-address = \"acme.example\" },\n  { id = \"https://accounts.google.com/samlrp/01abcdefghijklm\", name = \"Google Cloud Identity (member.acme.example)\", assertion-consumer-service = \"https://accounts.google.com/samlrp/01abcdefghijklm/acs\", sign-in = \"password-and-authenticator-app\", nameid-domain = \"member.acme.example\" },\n]",
        );
        let with_test_door = existing_three.replace(
            "nameid-domain = \"member.acme.example\" },\n]",
            concat!(
                "nameid-domain = \"member.acme.example\" },\n",
                "  { id = \"urn:federation:MicrosoftOnline\", name = \"Microsoft Entra ID (test-member.acme.example)\", assertion-consumer-service = \"https://login.microsoftonline.com/login.srf\", attributes = [\"IDPEmail\", \"http://schemas.microsoft.com/claims/authnmethodsreferences\"], nameid-format = \"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\", sign-in = \"password-and-authenticator-app\", nameid-domain = \"test-member.acme.example\", https-issuer = true },\n",
                "  { id = \"https://accounts.google.com/samlrp/0123456789abcde\", name = \"Google Cloud Identity (test-member.acme.example)\", assertion-consumer-service = \"https://accounts.google.com/samlrp/0123456789abcde/acs\", sign-in = \"password-and-authenticator-app\", nameid-domain = \"test-member.acme.example\", https-issuer = true },\n",
                "]",
            ),
        );

        let before_local =
            render(&local_base, &parse(&existing_three)).expect("existing three doors render");
        let after_local = render(&local_base, &parse(&with_test_door))
            .expect("test door with https-issuer renders");

        // Local OAuth base-url stays http:// unchanged.
        assert!(
            after_local.contains("<base-url>http://id.acme.localhost</base-url>"),
            "OAuth base-url must stay http://"
        );

        // The test door profile emits the https:// issuer-override right after </request-bindings>.
        let door = block_of(
            &after_local,
            "<id>saml-idp-test-member-acme-example</id>",
            "profile",
        );
        assert!(
            door.contains(
                "<request-bindings>\n            <redirect/>\n            <post/>\n          </request-bindings>\n          <issuer-override>https://id.acme.localhost/saml/sso/test-member.acme.example/metadata</issuer-override>"
            ),
            "expected https issuer-override right after request-bindings:\n{door}"
        );
        assert!(
            door.contains("<uri>/saml/sso/test-member.acme.example</uri>"),
            "{door}"
        );
        assert!(door.contains("<expose-metadata/>"), "{door}");
        assert!(
            door.contains("<signing-keystore-id>default-signing-key</signing-keystore-id>"),
            "{door}"
        );

        // Both Entra and Google SPs share the door cleanly, with both request bindings and the
        // single deduplicated door authenticator.
        let entra = block_of(
            door,
            "<id>urn:federation:MicrosoftOnline</id>",
            "service-provider",
        );
        assert!(
            entra.contains("<url>https://login.microsoftonline.com/login.srf</url>"),
            "{entra}"
        );
        assert!(entra.contains("<attribute>IDPEmail</attribute>"), "{entra}");
        assert!(
            entra.contains(
                "<attribute>http://schemas.microsoft.com/claims/authnmethodsreferences</attribute>"
            ),
            "{entra}"
        );
        assert!(
            entra.contains("<format>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</format>"),
            "{entra}"
        );
        assert!(
            entra.contains(
                "<allowed-authenticators>html-mfa-test-member-acme-example</allowed-authenticators>"
            ),
            "{entra}"
        );
        assert!(entra.contains("<request-bindings>\n                <redirect/>\n                <post/>\n              </request-bindings>"), "{entra}");

        let google = block_of(
            door,
            "<id>https://accounts.google.com/samlrp/0123456789abcde</id>",
            "service-provider",
        );
        assert!(
            google.contains("<url>https://accounts.google.com/samlrp/0123456789abcde/acs</url>"),
            "{google}"
        );
        assert!(
            google.contains(
                "<allowed-authenticators>html-mfa-test-member-acme-example</allowed-authenticators>"
            ),
            "{google}"
        );
        assert!(google.contains("<request-bindings>\n                <redirect/>\n                <post/>\n              </request-bindings>"), "{google}");

        // Shared authenticator, endpoint, and action+procedure are each emitted once.
        for (want, count) in [
            ("<id>html-mfa-test-member-acme-example</id>", 1),
            (
                "<endpoints>saml-sso-test-member-acme-example</endpoints>",
                1,
            ),
            ("<id>qualify-subject-test-member-acme-example</id>", 2),
        ] {
            assert_eq!(
                after_local.matches(want).count(),
                count,
                "expected {count} of `{want}`"
            );
        }

        // In the module's own `config.xml`, the issuer keeps the `$bt{{ config::self.oauth.host }}`
        // expression and `<base-url>` stays as it is.
        let after_template = render(REAL_BASE, &parse(&with_test_door)).expect("template renders");
        assert!(
            after_template.contains(
                "<base-url>$bt{{ config::self.oauth.protocol }}://$bt{{ config::self.oauth.host }}</base-url>"
            ),
            "template base-url unchanged"
        );
        let template_door = block_of(
            &after_template,
            "<id>saml-idp-test-member-acme-example</id>",
            "profile",
        );
        assert!(
            template_door.contains(
                "<issuer-override>https://$bt{{ config::self.oauth.host }}/saml/sso/test-member.acme.example/metadata</issuer-override>"
            ),
            "template issuer-override:\n{template_door}"
        );

        // The other doors and their authenticators carry no issuer-override and render the same,
        // byte for byte.
        for (marker, tag) in [
            ("<id>saml-idp</id>", "profile"),
            ("<id>saml-idp-acme-example</id>", "profile"),
            ("<id>saml-idp-member-acme-example</id>", "profile"),
            ("<id>html-mfa</id>", "authenticator"),
            ("<id>html-mfa-acme-example</id>", "authenticator"),
            ("<id>html-mfa-member-acme-example</id>", "authenticator"),
        ] {
            let block = block_of(&after_local, marker, tag);
            assert!(
                !block.contains("<issuer-override>"),
                "{marker} must not gain issuer-override"
            );
            assert_eq!(
                block_of(&before_local, marker, tag),
                block,
                "{marker} renders byte-for-byte unchanged"
            );
        }

        // Validation: refused outside a nameid-domain door, or when parties on one door disagree.
        let on_base = TWO_DOORS.replace(
            "subject-domain = \"member.acme.example\" }",
            "subject-domain = \"member.acme.example\", https-issuer = true }",
        );
        let e = render(&local_base, &parse(&on_base)).unwrap_err();
        assert!(
            e.contains("only supported on a `nameid-domain` door"),
            "{e}"
        );

        let on_confirmed = TWO_DOORS.replace(
            "confirmed-address = \"acme.example\" }",
            "confirmed-address = \"acme.example\", https-issuer = true }",
        );
        let e = render(&local_base, &parse(&on_confirmed)).unwrap_err();
        assert!(
            e.contains("only supported on a `nameid-domain` door"),
            "{e}"
        );

        let disagree = with_test_door.replacen(
            "nameid-domain = \"test-member.acme.example\", https-issuer = true",
            "nameid-domain = \"test-member.acme.example\"",
            1,
        );
        let e = render(&local_base, &parse(&disagree)).unwrap_err();
        assert!(e.contains("disagreeing"), "{e}");
    }

    const ACME_AUTH: &str = r#"
[acme]
registration = [{ username-is-email = false, usernames-are-local-parts = true }]
email = [{ sender = "no-reply@mail.acme.example", verify-registration = true, verification = "code", verification-period = 21600, unverified-account-period = 86400 }]
oauth-client = [
  { id = "web-app", authentication = "secret", redirect-uris = ["https://app.acme.example/"], audience = "web-app", scopes = ["openid", "profile", "email"], capabilities = ["code"], sign-in = "password-and-authenticator-app" },
]
"#;

    /// Runs the rendered actions after a password reset, and the claims for the token, against a
    /// stand-in for Curity's account store in `node`. The scripts are the ones in the rendered
    /// `config.xml` (`subject-to-stored-username` and `post-reset-confirm-assess`), and the
    /// stand-in does what its `<update-account>` and `<lookup-account>` say.
    fn run_post_reset_chain_on_rendered(rendered: &str, scenario_js: &str) -> String {
        let mut procedures = BTreeMap::new();
        let mut rest = rendered;
        while let Some(open) = rest.find("<transformation-procedure>\n") {
            let after = &rest[open + "<transformation-procedure>\n".len()..];
            let close = after
                .find("</transformation-procedure>")
                .expect("procedure closed");
            let block = &after[..close];
            let id = block
                .split("<id>")
                .nth(1)
                .unwrap()
                .split("</id>")
                .next()
                .unwrap();
            let b64 = block
                .split("<script>")
                .nth(1)
                .unwrap()
                .split("</script>")
                .next()
                .unwrap();
            let js = String::from_utf8(b64_decode(b64).expect("valid base64")).expect("utf-8 js");
            procedures.insert(id.to_string(), js);
            rest = &after[close + "</transformation-procedure>".len()..];
        }

        // Verify the rendered XML carries the exact action chain and update-account operations
        // before running the procedures.
        for auth in ["default-authenticator", "html-mfa"] {
            let block = block_of(rendered, &format!("<id>{auth}</id>"), "authenticator");
            let chain = logins(block);
            assert!(
                chain.starts_with(&[
                    "username-lookup",
                    "subject-to-stored-username",
                    "post-reset-confirm-assess",
                    "post-reset-confirm-record",
                    "post-reset-confirm-lookup",
                ]),
                "{auth} must start with the 5-action post-reset confirmation chain: {chain:?}"
            );
        }
        let record = block_of(
            rendered,
            "<id>post-reset-confirm-record</id>",
            "authentication-action",
        );
        assert!(
            record.contains("<name>confirm-unconfirmed-email</name>"),
            "{record}"
        );
        assert!(
            record.contains("<source-attribute-path>unconfirmedEmails</source-attribute-path>"),
            "{record}"
        );
        assert!(
            record.contains("<target-attribute-path>emails</target-attribute-path>"),
            "{record}"
        );
        assert!(
            record.contains("<name>activate-unconfirmed-account</name>"),
            "{record}"
        );
        assert!(
            record.contains("<source-attribute-path>unconfirmedActive</source-attribute-path>"),
            "{record}"
        );
        assert!(
            record.contains("<target-attribute-path>active</target-attribute-path>"),
            "{record}"
        );

        let stored_js = procedures
            .get(STORED_USERNAME)
            .expect("stored-username procedure");
        let assess_js = procedures
            .get(POST_RESET_ASSESS)
            .expect("post-reset-confirm-assess procedure");
        assert_eq!(assess_js, POST_RESET_SCRIPT);

        let harness = format!(
            r#"
const assert = require("node:assert/strict");
const storedFn = new Function({stored_js:?} + "\nreturn result;")();
const assessFn = new Function({assess_js:?} + "\nreturn result;")();

function runPostResetLogin(store, typedSubject) {{
  // Setting a new password leaves `active` as it was, and Curity then signs the person in without
  // looking at it.
  let subjectAttributes = {{ subject: typedSubject }};

  // 1. username-lookup (by-username -> subject-attributes.account)
  const found1 = store.getByUserName(subjectAttributes.subject);
  if (!found1) {{
    return {{ authenticated: false, token: null, error: "Account not found" }};
  }}
  subjectAttributes.account = structuredClone(found1);

  try {{
    // 2. subject-to-stored-username
    subjectAttributes = storedFn({{ attributeMap: subjectAttributes }});

    // 3. post-reset-confirm-assess
    subjectAttributes = assessFn({{ attributeMap: subjectAttributes }});
  }} catch (err) {{
    return {{ authenticated: false, token: null, error: String(err) }};
  }}

  // 4. post-reset-confirm-record (update-account with source-attribute-is-required = false)
  const current = structuredClone(store.getByUserName(subjectAttributes.subject));
  if (subjectAttributes.unconfirmedEmails !== undefined) {{
    current.emails = structuredClone(subjectAttributes.unconfirmedEmails);
  }}
  if (subjectAttributes.unconfirmedActive !== undefined) {{
    current.active = subjectAttributes.unconfirmedActive;
  }}
  store.updateAccount(current);

  // 5. post-reset-confirm-lookup (by-username -> subject-attributes.account)
  const found2 = store.getByUserName(subjectAttributes.subject);
  subjectAttributes.account = structuredClone(found2);

  // 6. require-mfa and token issuance via AccountManagerClaimsProvider
  const acct = store.getByUserName(subjectAttributes.subject);
  const claims = {{ sub: subjectAttributes.subject }};
  // Curity's own claims provider gives claims only for an account that is active.
  if (acct && acct.active === true) {{
    const primaryEmail = acct.emails && acct.emails.find(e => e.primary) || (acct.emails && acct.emails[0]);
    if (primaryEmail && primaryEmail.value) {{
      claims.email = primaryEmail.value;
      claims.email_verified = Boolean(primaryEmail.verified);
    }}
    if (acct.name) {{
      if (acct.name.givenName) claims.given_name = acct.name.givenName;
      if (acct.name.familyName) claims.family_name = acct.name.familyName;
      const full = [acct.name.givenName, acct.name.familyName].filter(Boolean).join(" ");
      if (full) claims.name = full;
    }}
  }}
  return {{ authenticated: true, token: claims, error: null }};
}}

{scenario_js}
"#
        );

        let out = std::process::Command::new("node")
            .arg("-e")
            .arg(&harness)
            .output()
            .expect("run node to execute rendered Curity procedures");
        assert!(
            out.status.success(),
            "node scenario failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf-8 stdout")
    }

    /// An account whose confirmation code was never entered, and whose holder resets the password
    /// from the mailed link: either it is active and its token carries its email, or there is no
    /// token. An account that isn't active never holds one.
    #[test]
    fn unconfirmed_reset_gets_no_inactive_token() {
        let out = render(REAL_BASE, &parse(ACME_AUTH)).expect("acme auth config renders");
        let stdout = run_post_reset_chain_on_rendered(
            &out,
            r#"
const accounts = new Map();
// Registered through the form, confirmation code never entered: active = false, emails[0].verified = false.
accounts.set("pat", {
  id: "acc-unconfirmed-1",
  userName: "pat",
  active: false,
  name: { givenName: "Pat", familyName: "Example" },
  emails: [{ value: "pat@other.example", primary: true, verified: false }],
});
const store = {
  getByUserName: u => accounts.get(u.toLowerCase()),
  updateAccount: a => accounts.set(a.userName.toLowerCase(), a),
};

const res = runPostResetLogin(store, "pat");
const stored = store.getByUserName("pat");
assert.equal(res.authenticated, true, "unconfirmed pending account completes post-reset sign-in");
assert.equal(stored.active, true, "account is activated in the store");
assert.equal(stored.emails[0].verified, true, "primary email is marked verified");
assert.notEqual(res.token, null, "token is issued");
assert.equal(res.token.email, "pat@other.example", "token carries the account's email");
assert.equal(res.token.email_verified, true, "token carries email_verified = true");
assert.equal(res.token.name, "Pat Example", "token carries the account's name");
// In no case does an inactive account hold a token:
assert.ok(!(res.token !== null && stored.active !== true), "an inactive account never holds a token");
console.log("OK:unconfirmed-reset-gets-no-inactive-token");
"#,
        );
        assert!(
            stdout.contains("OK:unconfirmed-reset-gets-no-inactive-token"),
            "{stdout}"
        );
    }

    /// A confirmed, active account whose holder resets the password is signed in as before, with
    /// name and email in the token.
    #[test]
    fn confirmed_reset_still_signs_in() {
        let out = render(REAL_BASE, &parse(ACME_AUTH)).expect("acme auth config renders");
        let stdout = run_post_reset_chain_on_rendered(
            &out,
            r#"
const accounts = new Map();
accounts.set("confirmeduser", {
  id: "acc-confirmed-1",
  userName: "confirmeduser",
  active: true,
  name: { givenName: "Clara", familyName: "Member" },
  emails: [{ value: "clara@acme.example", primary: true, verified: true }],
});
let updateCalls = 0;
const store = {
  getByUserName: u => accounts.get(u.toLowerCase()),
  updateAccount: a => {
    updateCalls += 1;
    accounts.set(a.userName.toLowerCase(), a);
  },
};

const res = runPostResetLogin(store, "ConfirmedUser");
const stored = store.getByUserName("confirmeduser");
assert.equal(res.authenticated, true, "confirmed account signs in after password reset");
assert.equal(stored.active, true, "account remains active");
assert.equal(stored.emails[0].verified, true, "email remains verified");
assert.equal(res.token.sub, "confirmeduser", "subject is stored username");
assert.equal(res.token.name, "Clara Member", "token carries name");
assert.equal(res.token.given_name, "Clara", "token carries given_name");
assert.equal(res.token.family_name, "Member", "token carries family_name");
assert.equal(res.token.email, "clara@acme.example", "token carries email");
console.log("OK:confirmed-reset-still-signs-in");
"#,
        );
        assert!(
            stdout.contains("OK:confirmed-reset-still-signs-in"),
            "{stdout}"
        );
    }

    /// An account that was confirmed and later deactivated stays inactive after a password reset,
    /// and gets no token. The same goes for one that was erased.
    #[test]
    fn deactivated_reset_stays_out() {
        let out = render(REAL_BASE, &parse(ACME_AUTH)).expect("acme auth config renders");
        let stdout = run_post_reset_chain_on_rendered(
            &out,
            r#"
const accounts = new Map();
// 1. The address was confirmed by code, and the account was deactivated later.
accounts.set("deactivateduser", {
  id: "acc-deactivated-1",
  userName: "deactivateduser",
  active: false,
  name: { givenName: "Dana", familyName: "Former" },
  emails: [{ value: "dana@acme.example", primary: true, verified: true }],
});
// 2. An erased account: not active, no emails, the `erased` attribute set.
accounts.set("eraseduser", {
  id: "acc-erased-1",
  userName: "eraseduser",
  active: false,
  erased: { at: 1761955200 },
});
const store = {
  getByUserName: u => accounts.get(u.toLowerCase()),
  updateAccount: a => accounts.set(a.userName.toLowerCase(), a),
};

const deactRes = runPostResetLogin(store, "deactivateduser");
const deactStored = store.getByUserName("deactivateduser");
assert.equal(deactRes.authenticated, false, "deactivated account is denied sign-in");
assert.equal(deactRes.token, null, "no token is issued to deactivated account");
assert.equal(deactStored.active, false, "deactivated account stays inactive");
assert.match(deactRes.error, /deactivated/, "reason names deactivated account");

const erasedRes = runPostResetLogin(store, "eraseduser");
const erasedStored = store.getByUserName("eraseduser");
assert.equal(erasedRes.authenticated, false, "erased account is denied sign-in");
assert.equal(erasedRes.token, null, "no token is issued to erased account");
assert.equal(erasedStored.active, false, "erased account stays inactive");
assert.match(erasedRes.error, /erased/, "reason names erased account");
console.log("OK:deactivated-reset-stays-out");
"#,
        );
        assert!(
            stdout.contains("OK:deactivated-reset-stays-out"),
            "{stdout}"
        );
    }

    /// **The pages that replace Curity's own**: each is placed over the vendor's, and none names Curity.
    #[test]
    fn the_replaced_pages_are_placed_and_name_no_vendor() {
        const MAIN_TOML: &str = include_str!("../../../../../components/curity/variants/main.toml");
        const CREATE_ACCOUNT_MESSAGES: &str = include_str!(
            "../../../../../components/curity/file-config/main/create-account.messages"
        );
        const TOTP_REGISTER_VM: &str =
            include_str!("../../../../../components/curity/file-config/main/totp-register.vm");
        const TOTP_REGISTER_MESSAGES: &str = include_str!(
            "../../../../../components/curity/file-config/main/totp-register.messages"
        );
        const RECOVERY_CODES_MESSAGES: &str = include_str!(
            "../../../../../components/curity/file-config/main/recovery-codes.messages"
        );
        const SET_PASSWORD_LANDING_VM: &str = include_str!(
            "../../../../../components/curity/file-config/main/set-password-landing.vm"
        );
        const SET_PASSWORD_MESSAGES: &str =
            include_str!("../../../../../components/curity/file-config/main/set-password.messages");
        const FORGOT_PASSWORD_MESSAGES: &str = include_str!(
            "../../../../../components/curity/file-config/main/forgot-password.messages"
        );
        const POWEREDBY_VM: &str =
            include_str!("../../../../../components/curity/file-config/main/poweredby.vm");

        // 1. Verify placed-files in variants/main.toml wire every override into Curity's overrides tree.
        for (src, dest) in [
            (
                "file-config/poweredby.vm",
                "/opt/idsvr/usr/share/templates/overrides/fragments/poweredby.vm",
            ),
            (
                "file-config/forgot-password.messages",
                "/opt/idsvr/usr/share/messages/overrides/en/authenticator/html-form/reset-password/messages",
            ),
            (
                "file-config/totp-register.vm",
                "/opt/idsvr/usr/share/templates/overrides/authenticator/totp/register/index.vm",
            ),
            (
                "file-config/set-password-landing.vm",
                "/opt/idsvr/usr/share/templates/overrides/authenticator/html-form/set-password/landing.vm",
            ),
            (
                "file-config/set-password.messages",
                "/opt/idsvr/usr/share/messages/overrides/en/authenticator/html-form/set-password/messages",
            ),
        ] {
            assert!(
                MAIN_TOML.lines().any(|l| {
                    let mut parts = l.splitn(2, '=');
                    parts.next().map(str::trim) == Some(&format!("\"{src}\""))
                        && parts.next().map(str::trim) == Some(&format!("\"{dest}\""))
                }),
                "variants/main.toml must place {src} at {dest}"
            );
        }

        // 2. Verify poweredby.vm strips the vendor badge completely once Velocity block comments are removed.
        let strip_velocity_comments = |vm: &str| -> String {
            let mut s = vm.to_string();
            while let Some(start) = s.find("#*") {
                let end = s[start..].find("*###").expect("closed #* ... *### comment");
                s.replace_range(start..start + end + "*###".len(), "");
            }
            s.lines()
                .filter(|l| !l.trim_start().starts_with("##"))
                .collect::<Vec<_>>()
                .join("\n")
                .trim()
                .to_string()
        };
        assert_eq!(
            strip_velocity_comments(POWEREDBY_VM),
            "",
            "poweredby.vm must emit no markup"
        );

        // 3. Verify message bundles have plain wording and never name Curity.
        let acme_contribs = format!(
            "{ACME_AUTH}\n\
             brand = [{{ name = \"Acme\", logo = \"data:image/svg+xml;base64,QUNNRQ==\", logo-email = \"\", theme-css = \":root {{ --page-background-color: #06b6d4; --well-background-color: #ffffff; --color-text: #333333; --color-heading: #111827; --color-primary: #2563eb; --button-background-color: #2563eb; --button-border-color: #2563eb; }}\" }}]\n\
             terms = [{{ title = \"Privacy Policy\", url = \"https://legal.acme.example/privacy-policy/\" }}]\n"
        );
        let parsed_acme = parse(&acme_contribs);
        let rendered_create_msgs =
            messages(CREATE_ACCOUNT_MESSAGES, &parsed_acme).expect("create-account.messages");
        let rendered_totp_msgs = noted(TOTP_REGISTER_MESSAGES, &parsed_acme, "view.p1=", |n| {
            n.authenticator.as_deref()
        })
        .expect("totp-register.messages");
        let rendered_recovery_msgs = noted(
            RECOVERY_CODES_MESSAGES,
            &parsed_acme,
            "view.codes.description=",
            |n| n.recovery_codes.as_deref(),
        )
        .expect("recovery-codes.messages");

        for (name, bundle) in [
            ("create-account.messages", rendered_create_msgs.as_str()),
            ("totp-register.messages", rendered_totp_msgs.as_str()),
            ("recovery-codes.messages", rendered_recovery_msgs.as_str()),
            ("set-password.messages", SET_PASSWORD_MESSAGES),
            ("forgot-password.messages", FORGOT_PASSWORD_MESSAGES),
        ] {
            for line in bundle.lines().filter(|l| !l.trim_start().starts_with('#')) {
                assert!(
                    !line
                        .to_ascii_lowercase()
                        .replace("security", "")
                        .contains("curity"),
                    "{name} must not name Curity: {line}"
                );
                assert!(
                    !line.contains("emailed the following email address"),
                    "{name} must not contain 'emailed the following email address': {line}"
                );
            }
        }
        assert!(
            FORGOT_PASSWORD_MESSAGES.lines().any(|l| l
                == "view.success.further-instructions=Further instructions have been emailed to:"),
            "forgot-password.messages must mend view.success.further-instructions"
        );

        // 4. Verify totp-register.vm uses type="button" on #button-next and does not mark hidden #key required.
        let totp_body = strip_velocity_comments(TOTP_REGISTER_VM);
        assert!(
            totp_body.contains(r#"<button type="button" id="button-next""#),
            "totp-register.vm #button-next must have type=\"button\""
        );
        assert!(
            !totp_body.contains(r#"type="" id="button-next""#),
            "totp-register.vm #button-next must not have empty type=\"\""
        );
        let landing_body = strip_velocity_comments(SET_PASSWORD_LANDING_VM);
        assert!(
            !landing_body.to_ascii_lowercase().contains("curity"),
            "set-password-landing.vm must not name Curity"
        );
    }

    /// The `require-mfa/recovery-code` step has its throttler, and Curity's own schemas accept the
    /// rendered configuration.
    #[test]
    fn optinmfa_throttler_rendered() {
        const MAIN_TOML: &str = include_str!("../../../../../components/curity/variants/main.toml");
        assert!(
            MAIN_TOML
                .lines()
                .any(|l| l.trim() == r#"image = "curity.azurecr.io/curity/idsvr:11.6""#),
            "variants/main.toml must run idsvr:11.6"
        );

        let base_rendered = render(REAL_BASE, &parse_asking("")).expect("base config renders");
        let plain_contribs = format!(
            "{ACCOUNT_ID}\
             sign-in-floor = [{{ sign-in = \"password-and-authenticator-app\" }}]\n\
             email = [{{ sender = \"no-reply@mail.other.example\", verify-registration = true }}]\n\
             {SIGN_CLIENT}"
        );
        let plain_rendered =
            render(REAL_BASE, &parse(&plain_contribs)).expect("the account-id config renders");
        let acme_contribs = format!(
            "{ACME_AUTH}\n\
             saml-service-provider = [\n\
               {{ id = \"urn:federation:MicrosoftOnline\", name = \"Microsoft Entra ID\", assertion-consumer-service = \"https://login.microsoftonline.com/login.srf\", attributes = [\"IDPEmail\", \"http://schemas.microsoft.com/claims/authnmethodsreferences\"], nameid-format = \"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\", sign-in = \"password-and-authenticator-app\", subject-domain = \"member.acme.example\" }},\n\
               {{ id = \"urn:federation:MicrosoftOnline\", name = \"Microsoft Entra ID (acme.example)\", assertion-consumer-service = \"https://login.microsoftonline.com/login.srf\", attributes = [\"IDPEmail\", \"http://schemas.microsoft.com/claims/authnmethodsreferences\"], nameid-format = \"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\", sign-in = \"password-and-authenticator-app\", confirmed-address = \"acme.example\" }},\n\
               {{ id = \"https://accounts.google.com/samlrp/01abcdefghijklm\", name = \"Google Cloud Identity (member.acme.example)\", assertion-consumer-service = \"https://accounts.google.com/samlrp/01abcdefghijklm/acs\", sign-in = \"password-and-authenticator-app\", nameid-domain = \"member.acme.example\" }},\n\
             ]\n"
        );
        let acme_rendered = render(REAL_BASE, &parse(&acme_contribs)).expect("acme config renders");

        for (label, xml, has_mail) in [
            ("base", &base_rendered, false),
            ("account-id", &plain_rendered, true),
            ("acme", &acme_rendered, true),
        ] {
            // 1. `require-mfa` carries the throttler for recovery codes, with its children in the
            //    order the schema wants (`opt-in-mfa.yang`).
            let action = block_of(xml, "<id>require-mfa</id>", "authentication-action");
            assert!(
                action.contains(r#"<opt-in-mfa xmlns="https://curity.se/ns/ext-conf/opt-in-mfa">"#),
                "{label}: require-mfa must use opt-in-mfa namespace: {action}"
            );
            assert!(
                action.contains("<disable-recovery-codes>false</disable-recovery-codes>"),
                "{label}: recovery-code-throttler `when \"../disable-recovery-codes = 'false'\"` must hold: {action}"
            );
            assert!(
                action.contains(
                    "<recovery-code-throttler>\n                  \
                     <throttler>recovery-code</throttler>\n                \
                     </recovery-code-throttler>"
                ),
                "{label}: require-mfa must configure recovery-code-throttler -> recovery-code: {action}"
            );
            let order: Vec<usize> = [
                "<account-manager>",
                "<disable-recovery-codes>false</disable-recovery-codes>",
                "<allow-authentication-with-recovery-code>false</allow-authentication-with-recovery-code>",
                "<recovery-code-throttler>",
                "<allowed-second-factor>",
                "<opt-out-ttl-in-days>0</opt-out-ttl-in-days>",
            ]
            .iter()
            .map(|tag| {
                action
                    .find(tag)
                    .unwrap_or_else(|| panic!("{label}: missing {tag} in {action}"))
            })
            .collect();
            assert!(
                order.windows(2).all(|w| w[0] < w[1]),
                "{label}: opt-in-mfa children must follow 11.6 opt-in-mfa.yang order: {action}"
            );

            // 2. There is one `<throttlers>`, also when `email` is contributed, and it defines
            //    `recovery-code`: 5 attempts an hour, counted in `default-datasource`, with its
            //    children in the order the schema wants (`base.yang`).
            assert_eq!(
                xml.matches("<throttlers>").count(),
                1,
                "{label}: exactly one <throttlers> container in <facilities>"
            );
            assert_eq!(
                xml.matches("</throttlers>").count(),
                1,
                "{label}: exactly one </throttlers> closing tag"
            );
            let throttlers = block_of(
                xml,
                &format!("<id>{RECOVERY_CODE_THROTTLER}</id>"),
                "throttlers",
            );
            let rc_throttler = block_of(
                throttlers,
                &format!("<id>{RECOVERY_CODE_THROTTLER}</id>"),
                "throttler",
            );
            let t_order: Vec<usize> = [
                "<id>recovery-code</id>",
                "<rate-intervals>",
                "<rate-interval>",
                "<interval>3600</interval>",
                "<max-allowed-attempts>5</max-allowed-attempts>",
                "</rate-interval>",
                "</rate-intervals>",
                "<bucket>default-datasource</bucket>",
            ]
            .iter()
            .map(|tag| {
                rc_throttler
                    .find(tag)
                    .unwrap_or_else(|| panic!("{label}: missing {tag} in {rc_throttler}"))
            })
            .collect();
            assert!(
                t_order.windows(2).all(|w| w[0] < w[1]),
                "{label}: throttler children must follow base.yang order: {rc_throttler}"
            );

            // 3. What the throttlers refer to exists.
            assert!(
                xml.contains("<data-source>\n        <id>default-datasource</id>"),
                "{label}: bucket leafref target default-datasource must exist in /facilities/data-sources"
            );
            if has_mail {
                for id in [
                    RECOVERY_CODE_THROTTLER,
                    RESET_THROTTLER,
                    ACTIVATION_THROTTLER,
                    MAIL_THROTTLER,
                ] {
                    assert_eq!(
                        throttlers.matches(&format!("<id>{id}</id>")).count(),
                        1,
                        "{label}: throttler `{id}` must be declared once inside the single <throttlers> container: {throttlers}"
                    );
                }
            }

            // 4. The XML is well formed (`xmllint --noout`).
            use std::io::Write;
            let mut xmllint = std::process::Command::new("xmllint")
                .args(["--noout", "-"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn xmllint");
            xmllint
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(xml.as_bytes())
                .expect("write xml to xmllint");
            let lint_out = xmllint.wait_with_output().expect("wait xmllint");
            assert!(
                lint_out.status.success(),
                "{label}: xmllint failed:\n{}",
                String::from_utf8_lossy(&lint_out.stderr)
            );
        }

        // 5. Curity's own schemas accept the configuration, where docker has its image.
        const CURITY_USERS_XML: &str =
            include_str!("../../../../../components/curity/file-config/main/curity-users.xml");
        let inspect = std::process::Command::new("docker")
            .args(["image", "inspect", "curity.azurecr.io/curity/idsvr:11.6"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if inspect.is_ok_and(|s| s.success()) {
            let resolved_xml = acme_rendered
                .replace("$bt{{ config::self.oauth.protocol }}", "https")
                .replace("$bt{{ config::self.oauth.host }}", "id.acme.example")
                .replace(
                    "$bt{{ secrets::mounts.crypto.session-key }}",
                    "data:text/plain;base64,YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5YWJjZGVm",
                )
                .replace("$bt{{ secrets::mounts.introspection.client-secret }}", "secret")
                .replace("$bt{{ secrets::mounts.clients.web-app }}", "secret")
                .replace("$bt{{ config::links.db.host }}", "localhost")
                .replace("$bt{{ config::links.db.port }}", "5432")
                .replace("$bt{{ secrets::links.db.password }}", "secret")
                .replace(
                    "$bt{{ secrets::mounts.crypto.signing-key }}",
                    "data:application/pem;base64,YWJj",
                )
                .replace("$bt{{ config::links.mail.host }}", "localhost")
                .replace("$bt{{ config::links.mail.port }}", "587")
                .replace("$bt{{ secrets::links.mail.username }}", "mailer")
                .replace("$bt{{ secrets::links.mail.password }}", "secret");
            let resolved_users = CURITY_USERS_XML.replace(
                "$bt{{ secrets::mounts.admin.password }}",
                "Password123456789",
            );
            let confd_script = r#"
                set -eu
                CONFD=/opt/idsvr/bin/confd
                mkdir -p /tmp/cdb /tmp/state
                printf '%s' "$USERS_XML" > /tmp/cdb/curity-users.xml
                cat > /tmp/cdb/config.xml
                cat > /tmp/confd.conf <<EOF
<confdConfig xmlns="http://tail-f.com/ns/confd_cfg/1.0">
  <loadPath>
    <dir>/opt/idsvr/etc/fxs</dir>
    <dir>/opt/idsvr/etc</dir>
    $(for d in /opt/idsvr/var/.plugins/groups/*; do echo "<dir>$d</dir>"; done)
  </loadPath>
  <stateDir>/tmp/state</stateDir>
  <enableAttributes>true</enableAttributes>
  <cdb>
    <enabled>true</enabled>
    <dbDir>/tmp/cdb</dbDir>
    <operational><enabled>true</enabled></operational>
  </cdb>
  <datastores>
    <startup><enabled>false</enabled></startup>
    <candidate><enabled>true</enabled><implementation>confd</implementation><storage>auto</storage><filename>/tmp/cdb/candidate.db</filename></candidate>
    <running><access>read-write</access></running>
  </datastores>
  <cli><ssh><enabled>false</enabled></ssh></cli>
  <netconf><enabled>false</enabled></netconf>
</confdConfig>
EOF
                "$CONFD" -c /tmp/confd.conf --ignore-initial-validation
                "$CONFD" --stop
                "$CONFD" --cdb-debug-dump /tmp/cdb
            "#;
            use std::io::Write;
            let mut child = std::process::Command::new("docker")
                .args([
                    "run",
                    "--rm",
                    "-i",
                    "-e",
                    &format!("USERS_XML={resolved_users}"),
                    "--entrypoint",
                    "sh",
                    "curity.azurecr.io/curity/idsvr:11.6",
                    "-c",
                    confd_script,
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn docker confd 11.6 YANG check");
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(resolved_xml.as_bytes())
                .expect("write rendered xml to confd");
            let confd_out = child.wait_with_output().expect("wait docker confd");
            assert!(
                confd_out.status.success(),
                "Curity 11.6 confd YANG validation failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&confd_out.stdout),
                String::from_utf8_lossy(&confd_out.stderr)
            );
            let dump = String::from_utf8_lossy(&confd_out.stdout);
            for expected in [
                "/opt-in-mfa:opt-in-mfa/recovery-code-throttler/throttler = recovery-code",
                "/base:facilities/throttlers/throttler{recovery-code}/rate-intervals/rate-interval{3600}/max-allowed-attempts = 5",
                "/base:facilities/throttlers/throttler{recovery-code}/bucket = default-datasource",
                "/base:facilities/throttlers/throttler{password-reset}/rate-intervals/rate-interval{3600}/max-allowed-attempts = 5",
                "/base:facilities/throttlers/throttler{activation}/rate-intervals/rate-interval{3600}/max-allowed-attempts = 5",
                "/base:facilities/throttlers/throttler{email}/rate-intervals/rate-interval{3600}/max-allowed-attempts = 20",
            ] {
                assert!(
                    dump.contains(expected),
                    "expected `{expected}` in 11.6 CDB dump:\n{dump}"
                );
            }
        }
    }
}

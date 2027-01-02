# signet

Family identity provider for Racket: accounts, credentials and an
OIDC facade. Native language is 账号 → 权利 → 设备 Key (accounts,
rights, device keys); the OIDC facade (authorization code + PKCE,
EdDSA-signed ID tokens) is what relying parties see. Consumers use
[oidc-client](https://github.com/turlamai-labs/oidc-client); token
signing and verification come from [jose](https://github.com/turlamai-labs/jose).

Status: v0.7 — password hashing (PBKDF2-HMAC-SHA256, OWASP
parameters), SQLite store (accounts, single-use email codes, login
throttling, audit, OIDC clients with a scope allowlist, authorization
codes, access tokens, refresh-token families, device grants), verification-code
lifecycle with send throttling, an injectable Resend SMTP mailer, Ed25519
keyring with rotation, ID-token issuance, and the full code-flow surface:
authorize-request validation (the RFC 6749 4.1.2.1 redirect-trust
ladder), a signed login form (password or one-time code), PKCE S256
redemption (RFC 7636), client authentication (public + PKCE, or
client_secret), refresh-token rotation with reuse detection (RFC 6749
section 6), client-credentials tokens for machine callers (section 4.4), device authorization for devices with no browser (RFC 8628, the approval screen sharing the login throttle and audit trail),
userinfo bearer lookup, token introspection (RFC 7662) and revocation
(RFC 7009), and the discovery/JWKS/error HTTP documents, plus the two
surfaces past login: a self-service page (password reset by mailed code,
the recent-login list behind a signed mail link, sign-out-everywhere) and
a web admin console (password + mailbox code, server-side sessions,
client add/rotate/delete with one-time secret display). 675 behavior
checks; vectors for PBKDF2, RFC 7636 appendix B, and the jose/oidc-client
interop loops.

Known cost: pure-Racket PBKDF2 at the 600k default runs ~13.5 s
per verify (issue #1). Where libcrypto binds, the same KDF runs
through PKCS5_PBKDF2_HMAC and a verify is milliseconds; the pure
implementation stays the normative one and the vectors pin both
backends to identical output. Which path a box takes:

```racket
(require signet/password) (libcrypto-pbkdf2-available?)
```

Racket 9.0+; system dependencies: SQLite, plus libcrypto for the
accelerated KDF (optional — the pure path always works).

## Admin CLI

`examples/signetctl.rkt` is the whole administration surface: accounts,
OIDC clients, signing keys and the audit read-back, all through the
library's own store, password and code APIs so hashing parameters and
normalization live in exactly one place. Client add/rotate/delete is also
available in the web console; the CLI stays the scriptable path and the
only place to set the admin flag.

```bash
racket examples/signetctl.rkt signet.db add-client portal - https://app.example.com/cb
racket examples/signetctl.rkt signet.db add-account me@example.com 'correct horse battery' --verified
racket examples/signetctl.rkt signet.db set-admin me@example.com on
racket examples/signetctl.rkt signet.db list-accounts
racket examples/signetctl.rkt signet.db issue-code me@example.com login
racket examples/signetctl.rkt signet.db audit-query --limit=20
```

Every mutating action writes an `admin-*` audit row, and destructive ones
refuse to run without `--yes`.

## Self-service pages

Three pages exist for the account owner, none of which needs a login:

- `/signup` — receive a code by mail, then set a password. The address is
  claimed as a passwordless row when the code is minted, so the row cannot
  log in or hold a grant until the code is redeemed.
- `/reset` — receive a code by mail, then set a new password. A live
  `reset` code is mailbox proof; success also ends every existing
  session of that account.
- `/account` — ask for a mailed link (15 minutes, EdDSA-signed) that
  shows the recent logins (user agent + client) and offers one button:
  sign out everywhere, which deletes the account's bearer tokens.

Disabled accounts can do none of them, and a signup code never rewrites a
password: an admin's decision is not undoable from these forms, and an
existing password is not a reset shortcut.

## Long-lived sessions

An authorization code buys an hour. A product that should stay signed in
asks for `offline_access` in its scope and gets a `refresh_token` with the
code redemption:

- Thirty-day window per token, rotation on every use: the presented token
  dies with the request that spent it and the response carries its
  successor, so a stolen token is worth one request at most.
- Tokens are stored hashed, grouped into one family per login. A spent
  value coming back is not a retry but a second party holding a copy, so the
  whole family is revoked (`refresh-reuse` in the audit table) and the RP is
  told `invalid_grant` — the user goes back through login.
- A refresh request may narrow the grant, never widen it; asking for more
  is `invalid_scope` and does not spend the token. The token stays bound to
  the client it was issued to.
- A refresh response carries no ID token: the RP already holds one, and a
  second assertion without the original `nonce` would be unverifiable.
- Sign-out-everywhere (`/account`, `/logout`, a successful password reset)
  revokes the account's refresh families along with its bearer tokens;
  expiry is a plain timeout and revokes nothing.
- Access tokens already minted from a burnt family keep their hour: they are
  not linked to a family, and the window is short enough that tracking the
  link would buy little.

Scopes are the three this issuer honours: `openid`, `email`,
`offline_access`. Anything else is refused at the authorize endpoint
instead of being stored and silently ignored.

## Token introspection and revocation

A resource server that receives a bearer token can ask this issuer what it
is, instead of trusting the token's shape:

```bash
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d token=$ACCESS_TOKEN \
  https://id.example.com/introspect
# {"active":true,"token_type":"Bearer","client_id":"...","sub":"7",
#  "scope":"openid email offline_access","exp":1767300000}
```

- `/introspect` (RFC 7662) answers a confidential client only, about the
  tokens that client was issued. Anything else — an unknown value, an expired
  one, another product's token — answers `{"active":false}` with no further
  detail, so a leaked secret cannot inventory somebody else's sessions.
  `exp` is the token's real expiry.
- `/revoke` (RFC 7009) is idempotent and always 200: revoking an unknown
  token, or one belonging to another client, reveals nothing and changes
  nothing. Revoking a refresh token takes its whole family, so the next
  rotation cannot walk back in.
- Both endpoints take HTTP Basic client authentication (advertised in
  discovery as `introspection_endpoint_auth_methods_supported`), and their
  responses carry `Cache-Control: no-store` — as do token responses.

## Machine callers

A service that needs to call another service asks for a token as itself:

```bash
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d scope="openid email" https://id.example.com/token
# {"access_token":"...","token_type":"Bearer","expires_in":3600,
#  "scope":"openid email"}
```

- `scope` is bounded by the client's registered allowlist
  (`signetctl add-client ... --scope="openid email"`), not by what the
  caller asks for: a service cannot widen itself into another product's
  scopes, and `offline_access` is out of reach for a machine. Asking for
  anything outside the allowlist is `invalid_scope` and issues nothing.
- The grant requires a confidential client; a public client has no secret
  to authenticate with, so it cannot speak for itself.
- No refresh token and no ID token: a machine can simply ask again, and a
  long-lived credential with nobody to sign it out is a liability.
- The token is a real bearer for introspection — `sub` is the client id
  (RFC 9068 §2.2) — but `userinfo` says nothing about it: there is no user
  behind it, and the endpoint must not invent one.

## Devices with no browser

A television, a set-top box, a CLI on a headless machine: none of them can
show a login page or keep a secret. RFC 8628 splits the flow in two — the
device asks for a grant, a person approves it somewhere they are already
signed in:

```bash
# on the device
curl -s -d client_id=tv https://id.example.com/device_authorization
# {"device_code":"...","user_code":"MBRT-HCCV",
#  "verification_uri":"https://id.example.com/device",
#  "verification_uri_complete":"https://id.example.com/device?user_code=MBRT-HCCV",
#  "expires_in":600,"interval":5}

# the device shows MBRT-HCCV and polls with its own code
curl -s -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
  -d client_id=tv -d device_code="$DEVICE_CODE" https://id.example.com/token
```

- The short code is typed by hand, so it is eight characters from an
  alphabet with no vowels and no look-alike letters, grouped `XXXX-XXXX`.
  Case and hyphens are dropped before the lookup: `mbrt-hccv` finds
  `MBRT-HCCV`. Codes live ten minutes — the person is standing next to the
  device, not signing up for anything.
- The device endpoint asks **only** which client is calling: a device has no
  safe place for a client secret. Scope, when the device asks for any, is
  still bounded by that client's allowlist; beyond it is `invalid_scope` and
  nothing is created.
- Approval is a login: the same password, the same mailbox code, the same
  five-attempts-per-fifteen-minutes window and audit words as the sign-in
  form. A denial is recorded as plainly as a yes, and a decided code cannot
  be decided again.
- Polling answers with the RFC's four states: `authorization_pending`,
  `slow_down` (which also raises the stored interval by five seconds, so the
  rhythm a client is judged by is the one it was told about), `access_denied`
  and `expired_token`. The device code is spent exactly once — a second poll
  with the same code is `invalid_grant`, and two polls racing for one grant
  cannot both get tokens.
- What comes back is an ordinary user token: `userinfo` answers with the
  person, an ID token when the scope carries `openid`, and a refresh half
  only when the device asked for `offline_access` (a device that keeps no
  secret should not ask).

## RP-initiated logout

`/logout` is the OIDC `end_session_endpoint` (advertised in discovery). It
requires an `id_token_hint` this issuer signed and addressed to a
registered client, revokes that account's bearer tokens, and only then
redirects — to a `post_logout_redirect_uri` registered for the same
client, carrying `state` through. Anything else is refused without a
redirect; with no target at all the browser lands on a local "signed out"
page.

## Admin console

`/admin` is a three-screen console: login (account password **and** a
live mailbox code), the dashboard (accounts with disable/enable/delete,
clients with add/rotate-secret/delete, the last 50 audit rows), and
logout. Sessions are server-side rows — twelve hours absolute, cookie
`signet_admin` scoped to `/admin` with `HttpOnly` + `SameSite=Strict`
(+ `Secure` on an https issuer) — and every form carries a per-session
csrf token. Demoting or disabling an admin from the CLI ends their
session on the next request.

Client administration in the console keeps the one property the CLI
offers and a web page cannot: a generated secret is shown exactly once,
on the page that returns it, and only its sha256 rests in the store.
Rotating replaces the hash in a single statement and takes effect on the
next request; deleting a client also deletes its authorization codes and
bearer tokens and revokes its refresh families, so a deregistered product
stops working immediately rather than when its tokens age out (a revoked
refresh row is kept, not deleted, so a later replay still trips the
family detector). The allowlist is edited here: authorize requests may
ask for any subset of it, and `client_credentials` may not exceed it.

Who is an admin is only ever set from the CLI (`set-admin`); the console
cannot grant the flag, add accounts or change addresses — those stay in
`signetctl`.

## Deployment

`deploy/` carries the systemd unit, the environment template and the
runbook: install, TLS reverse proxy, first boot, backup/restore, signing
key rotation window, audit queries, Casdoor rollback drill and the
failure table. The service is `racket -l signet/service`, configured
entirely through `SIGNET_*` environment variables.


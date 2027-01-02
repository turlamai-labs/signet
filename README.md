# signet

Family identity provider for Racket: accounts, credentials and an
OIDC facade. Native language is 账号 → 权利 → 设备 Key (accounts,
rights, device keys); the OIDC facade (authorization code + PKCE,
EdDSA-signed ID tokens) is what relying parties see. Consumers use
[oidc-client](https://github.com/turlamai-labs/oidc-client); token
signing and verification come from [jose](https://github.com/turlamai-labs/jose).

Status: v0.2 — password hashing (PBKDF2-HMAC-SHA256, OWASP
parameters), SQLite store (accounts, single-use email codes, login
throttling, audit, OIDC clients, authorization codes, access tokens),
verification-code lifecycle with send throttling, an injectable
Resend SMTP mailer, Ed25519 keyring with rotation, ID-token
issuance, and the full code-flow surface: authorize-request
validation (the RFC 6749 4.1.2.1 redirect-trust ladder), a signed
login form (password or one-time code), PKCE S256 redemption
(RFC 7636), client authentication (public + PKCE, or
client_secret), userinfo bearer lookup, and the discovery/JWKS/
error HTTP documents, plus the two surfaces past login: a
self-service page (password reset by mailed code, the recent-login
list behind a signed mail link, sign-out-everywhere) and a web
admin console (password + mailbox code, server-side sessions).
355 behavior checks; vectors for PBKDF2,
RFC 7636 appendix B, and the jose/oidc-client interop loops.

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
normalization live in exactly one place.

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
clients, the last 50 audit rows), and logout. Sessions are server-side
rows — twelve hours absolute, cookie `signet_admin` scoped to `/admin`
with `HttpOnly` + `SameSite=Strict` (+ `Secure` on an https issuer) —
and every form carries a per-session csrf token. Demoting or disabling
an admin from the CLI ends their session on the next request.

Who is an admin is only ever set from the CLI (`set-admin`); the console
cannot grant the flag, add accounts, change addresses or rotate keys —
those stay in `signetctl`.

## Deployment

`deploy/` carries the systemd unit, the environment template and the
runbook: install, TLS reverse proxy, first boot, backup/restore, signing
key rotation window, audit queries, Casdoor rollback drill and the
failure table. The service is `racket -l signet/service`, configured
entirely through `SIGNET_*` environment variables.


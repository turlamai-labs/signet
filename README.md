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
error HTTP documents. 197 behavior tests; vectors for PBKDF2,
RFC 7636 appendix B, and the jose/oidc-client interop loops.

Known cost: pure-Racket PBKDF2 at the 600k default runs ~13.5 s
per verify (issue #1) — tracked before the production migration.

Racket 9.0+; no system dependencies beyond SQLite.

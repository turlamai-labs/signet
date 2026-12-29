# signet

Family identity provider for Racket: accounts, credentials and an
OIDC facade. Native language is 账号 → 权利 → 设备 Key (accounts,
rights, device keys); the OIDC facade (authorization code + PKCE,
EdDSA-signed ID tokens) is what relying parties see. Consumers use
[oidc-client](https://github.com/turlamai-labs/oidc-client); token
signing and verification come from [jose](https://github.com/turlamai-labs/jose).

Status: v0.1 — password hashing (PBKDF2-HMAC-SHA256, OWASP
parameters), SQLite store (accounts, single-use email codes, login
throttling, audit, OIDC clients), verification-code lifecycle with
send throttling, an injectable Resend SMTP mailer, Ed25519 keyring
with rotation, ID-token issuance, and the discovery/JWKS/error HTTP
surface. The authorize and token endpoints land in the next slice.
109 behavior tests; vectors for PBKDF2 and the jose interop loop.

Racket 9.0+; no system dependencies beyond SQLite.

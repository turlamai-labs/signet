#lang racket/base

;; SQLite storage for signet: schema v1 (accounts, email codes,
;; login-throttle counters, audit events, OIDC clients). The store is
;; the only module that talks SQL; everything above it sees plain
;; values and total functions. Concurrency is serialized through a
;; connection semaphore (SQLite single-writer reality; the family
;; precedent runs one process per database).

(require racket/contract racket/string
         (prefix-in jose: jose)
         db)

(provide
 (contract-out
  [open-store! (->* (string?) (#:log-sql? boolean?) store?)]
  [store? (-> any/c boolean?)]
  [call/store
   (-> store? (-> any) any)]
  [store-account-add!
   (-> store? string? (or/c string? #f) exact-nonnegative-integer?)]
  [store-account-by-email
   (-> store? string? (or/c account? #f))]
  [store-account-by-id
   (-> store? exact-nonnegative-integer? (or/c account? #f))]
  [store-account-set-password-hash!
   (-> store? exact-nonnegative-integer? string? void?)]
  [store-account-set-email-verified!
   (-> store? exact-nonnegative-integer? void?)]
  [store-account-set-disabled!
   (-> store? exact-nonnegative-integer? boolean? void?)]
  [store-account-list (-> store? (listof account?))]
  [store-account-set-email!
   (-> store? exact-nonnegative-integer? string? void?)]
  [store-account-delete! (-> store? exact-nonnegative-integer? void?)]
  [store-account-set-admin!
   (-> store? exact-nonnegative-integer? boolean? void?)]
  [account? (-> any/c boolean?)]
  [account-id (-> account? exact-nonnegative-integer?)]
  [account-email (-> account? string?)]
  [account-email-verified? (-> account? boolean?)]
  [account-password-hash (-> account? (or/c string? #f))]
  [account-disabled? (-> account? boolean?)]
  [account-admin? (-> account? boolean?)]
  [store-login-event-add!
   (-> store? exact-nonnegative-integer? (or/c string? #f) (or/c string? #f) void?)]
  [store-login-events
   (->* (store? exact-nonnegative-integer?) (#:limit exact-nonnegative-integer?)
        (listof login-event?))]
  [login-event? (-> any/c boolean?)]
  [login-event-at (-> login-event? exact-nonnegative-integer?)]
  [login-event-user-agent (-> login-event? (or/c string? #f))]
  [login-event-client-id (-> login-event? (or/c string? #f))]
  [store-account-tokens-revoke!
   (-> store? exact-nonnegative-integer? exact-nonnegative-integer?)]
  [store-admin-session-add!
   (-> store? exact-nonnegative-integer? string? string? exact-nonnegative-integer? void?)]
  [store-admin-session-lookup
   (-> store? string? exact-nonnegative-integer? (or/c admin-session? #f))]
  [store-admin-session-delete! (-> store? string? void?)]
  [admin-session? (-> any/c boolean?)]
  [admin-session-account-id (-> admin-session? exact-nonnegative-integer?)]
  [admin-session-csrf (-> admin-session? string?)]
  [store-code-add!
   (-> store? exact-nonnegative-integer? string? string? exact-nonnegative-integer? void?)]
  [store-code-consume!
   (-> store? exact-nonnegative-integer? string? string? exact-nonnegative-integer? boolean?)]
  [store-throttle-hit!
   (-> store? string? exact-nonnegative-integer? exact-nonnegative-integer? exact-nonnegative-integer?)]
  [store-throttle-reset!
   (-> store? string? void?)]
  [store-audit-add!
   (-> store? string? (or/c exact-nonnegative-integer? #f) (or/c string? #f) void?)]
  [store-audit-list
   (->* (store?)
        (#:kind (or/c string? #f)
         #:account-id (or/c exact-nonnegative-integer? #f)
         #:limit exact-nonnegative-integer?)
        (listof audit-event?))]
  [audit-event? (-> any/c boolean?)]
  [audit-event-at (-> audit-event? exact-nonnegative-integer?)]
  [audit-event-kind (-> audit-event? string?)]
  [audit-event-account-id
   (-> audit-event? (or/c exact-nonnegative-integer? #f))]
  [audit-event-detail (-> audit-event? (or/c string? #f))]
  [store-client-add!
   (->* (store? string? (listof string?))
        (#:secret (or/c string? #f) #:scope string?)
        void?)]
  [store-client-list (-> store? (listof client?))]
  [store-client-lookup
   (-> store? string? (or/c client? #f))]
  [client? (-> any/c boolean?)]
  [client-id (-> client? string?)]
  [client-redirect-uris (-> client? (listof string?))]
  [client-secret-hash (-> client? (or/c string? #f))]
  [client-scope (-> client? string?)]
  [store-client-set-secret!
   (-> store? string? (or/c string? #f) exact-nonnegative-integer?)]
  [store-client-set-scope! (-> store? string? string? exact-nonnegative-integer?)]
  [store-client-delete! (-> store? string? void?)]
  [store-auth-code-add!
   (-> store? exact-nonnegative-integer? string? string? string?
       (or/c string? #f) string? string? exact-nonnegative-integer?
       exact-nonnegative-integer? string? void?)]
  [store-auth-code-consume!
   (-> store? string? string? exact-nonnegative-integer?
       (or/c auth-code? #f))]
  [store-access-token-add!
   (-> store? string? (or/c exact-nonnegative-integer? #f) string? string?
       exact-nonnegative-integer? void?)]
  [store-access-token-lookup
   (-> store? string? exact-nonnegative-integer? (or/c access-token? #f))]
  [auth-code? (-> any/c boolean?)]
  [auth-code-account-id (-> auth-code? exact-nonnegative-integer?)]
  [auth-code-redirect-uri (-> auth-code? string?)]
  [auth-code-scope (-> auth-code? string?)]
  [auth-code-nonce (-> auth-code? (or/c string? #f))]
  [auth-code-challenge (-> auth-code? string?)]
  [auth-code-method (-> auth-code? string?)]
  [auth-code-auth-time (-> auth-code? exact-nonnegative-integer?)]
  [store-signing-key-add!
   (-> store? string? string? void?)]
  [store-signing-keys (-> store? (listof (cons/c string? string?)))]
  [store-signing-key-list
   (-> store? (listof (cons/c string? exact-nonnegative-integer?)))]
  [store-signing-key-retire! (-> store? string? void?)]
  [access-token? (-> any/c boolean?)]
  [access-token-account-id
   (-> access-token? (or/c exact-nonnegative-integer? #f))]
  [access-token-client-id (-> access-token? string?)]
  [access-token-scope (-> access-token? string?)]
  [access-token-expires-at (-> access-token? exact-nonnegative-integer?)]
  ;; Refresh tokens are stored by hash and grouped into a family: one
  ;; family per login, one live member per family, rotation on use.
  [store-refresh-token-add!
   (-> store? string? string? exact-nonnegative-integer? string? string?
       exact-nonnegative-integer? void?)]
  [store-refresh-token-lookup
   (-> store? string? exact-nonnegative-integer? (or/c refresh-token? #f))]
  [store-refresh-token-consume!
   (-> store? string? exact-nonnegative-integer? boolean?)]
  [store-refresh-token-link! (-> store? string? string? void?)]
  [store-refresh-token-revoke-family!
   (-> store? string? exact-nonnegative-integer?)]
  [store-refresh-token-live-count
   (-> store? exact-nonnegative-integer? exact-nonnegative-integer?
       exact-nonnegative-integer?)]
  ;; RFC 7009 revocation: a client can only dispose of its own credentials,
  ;; and only the token it actually holds (the hash is the credential).
  [store-access-token-revoke!
   (-> store? string? string? exact-nonnegative-integer?)]
  [store-refresh-token-revoke!
   (-> store? string? string? exact-nonnegative-integer?)]
  [refresh-token? (-> any/c boolean?)]
  [refresh-token-account-id (-> refresh-token? exact-nonnegative-integer?)]
  [refresh-token-client-id (-> refresh-token? string?)]
  [refresh-token-scope (-> refresh-token? string?)]
  [refresh-token-family-id (-> refresh-token? string?)]
  [refresh-token-expires-at (-> refresh-token? exact-nonnegative-integer?)]
  [refresh-token-revoked? (-> refresh-token? boolean?)]
  [device-code? (-> any/c boolean?)]
  [device-code-hash (-> device-code? string?)]
  [device-code-client-id (-> device-code? string?)]
  [device-code-scope (-> device-code? string?)]
  [device-code-account-id (-> device-code? (or/c exact-nonnegative-integer? #f))]
  [device-code-status (-> device-code? symbol?)]
  [device-code-interval (-> device-code? exact-nonnegative-integer?)]
  [device-code-last-poll-at (-> device-code? (or/c exact-nonnegative-integer? #f))]
  [device-code-expires-at (-> device-code? exact-nonnegative-integer?)]
  [store-device-code-add!
   (-> store? string? string? string? string? exact-nonnegative-integer?
       exact-nonnegative-integer? exact-nonnegative-integer? void?)]
  [store-device-code-by-user-code
   (-> store? string? (or/c device-code? #f))]
  [store-device-code-lookup (-> store? string? (or/c device-code? #f))]
  [store-device-code-approve! (-> store? string? exact-nonnegative-integer?
                                   exact-nonnegative-integer?
                                   exact-nonnegative-integer?)]
  [store-device-code-deny! (-> store? string? exact-nonnegative-integer?
                               exact-nonnegative-integer?)]
  [store-device-code-touch! (-> store? string? exact-nonnegative-integer? void?)]
  [store-device-code-slow-down! (-> store? string? exact-nonnegative-integer?
                                    exact-nonnegative-integer?
                                    exact-nonnegative-integer?)]
  [store-device-code-consume! (-> store? string? exact-nonnegative-integer?
                                   (or/c device-code? #f))]))

;; --- schema -----------------------------------------------------------

(define schema-v1
  '("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"
    "INSERT OR IGNORE INTO schema_version (version) VALUES (1)"
    ;; stable numeric row ids; emails are unique and lowercased
    "CREATE TABLE IF NOT EXISTS account (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       email TEXT NOT NULL UNIQUE,
       email_verified INTEGER NOT NULL DEFAULT 0,
       password_hash TEXT,
       disabled INTEGER NOT NULL DEFAULT 0,
       created_at INTEGER NOT NULL)"
    ;; purpose: signup | reset | login ; code stored hashed (sha256 of code+salt)
    "CREATE TABLE IF NOT EXISTS email_code (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       account_id INTEGER NOT NULL REFERENCES account(id),
       purpose TEXT NOT NULL,
       code_hash TEXT NOT NULL,
       expires_at INTEGER NOT NULL,
       used_at INTEGER,
       created_at INTEGER NOT NULL)"
    ;; key: 'a:<account-id>' or 'i:<ip>'
    "CREATE TABLE IF NOT EXISTS throttle (
       key TEXT PRIMARY KEY,
       count INTEGER NOT NULL,
       window_started INTEGER NOT NULL)"
    "CREATE TABLE IF NOT EXISTS audit (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       at INTEGER NOT NULL,
       kind TEXT NOT NULL,
       account_id INTEGER,
       detail TEXT)"
    "CREATE TABLE IF NOT EXISTS client (
       client_id TEXT PRIMARY KEY,
       redirect_uris TEXT NOT NULL,
       client_secret_hash TEXT)"
    "CREATE INDEX IF NOT EXISTS email_code_account ON email_code(account_id)"))

;; Schema v2 adds the authorization-code-flow tables. Additive only:
;; v1 rows stay valid, and both statement lists are idempotent, so a
;; v1 database migrates by opening it once with this version.
(define schema-v2
  '("INSERT OR IGNORE INTO schema_version (version) VALUES (2)"
    ;; One-time authorization codes, stored hashed like email codes
    ;; (sha256 of code + client_id); the code itself never rests.
    "CREATE TABLE IF NOT EXISTS auth_code (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       code_hash TEXT NOT NULL,
       account_id INTEGER NOT NULL REFERENCES account(id),
       client_id TEXT NOT NULL,
       redirect_uri TEXT NOT NULL,
       scope TEXT NOT NULL,
       nonce TEXT,
       code_challenge TEXT NOT NULL,
       code_challenge_method TEXT NOT NULL,
       auth_time INTEGER NOT NULL,
       expires_at INTEGER NOT NULL,
       used_at INTEGER,
       created_at INTEGER NOT NULL)"
    ;; Opaque bearer access tokens, stored hashed; the token itself
    ;; never rests. Purge of expired rows is a service-layer job.
    "CREATE TABLE IF NOT EXISTS access_token (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       token_hash TEXT NOT NULL UNIQUE,
       account_id INTEGER NOT NULL REFERENCES account(id),
       client_id TEXT NOT NULL,
       scope TEXT NOT NULL,
       expires_at INTEGER NOT NULL,
       created_at INTEGER NOT NULL)"
    "CREATE INDEX IF NOT EXISTS auth_code_hash ON auth_code(code_hash)"
    "CREATE INDEX IF NOT EXISTS access_token_hash ON access_token(token_hash)"))

;; Schema v3 persists the Ed25519 signing keyring seeds so tokens stay
;; valid across restarts; the database's file permissions guard the
;; seeds the way they already guard password hashes.
(define schema-v3
  '("INSERT OR IGNORE INTO schema_version (version) VALUES (3)"
    "CREATE TABLE IF NOT EXISTS signing_key (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       kid TEXT NOT NULL UNIQUE,
       seed TEXT NOT NULL,
       created_at INTEGER NOT NULL)"))

;; Schema v4 adds the two screens the product needs past pure login: a
;; login-event log (what "your devices" shows) and the admin console's
;; server-side sessions. Additive only, like v2 and v3.
(define schema-v4
  '("INSERT OR IGNORE INTO schema_version (version) VALUES (4)"
    ;; One row per successful login: the raw user agent is the label the
    ;; account page shows, and it never leaves the owner's own view.
    "CREATE TABLE IF NOT EXISTS login_event (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       account_id INTEGER NOT NULL REFERENCES account(id),
       at INTEGER NOT NULL,
       user_agent TEXT,
       client_id TEXT)"
    ;; Admin console sessions: the cookie carries an opaque token, only its
    ;; hash rests here. csrf is the per-session form token.
    "CREATE TABLE IF NOT EXISTS admin_session (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       account_id INTEGER NOT NULL REFERENCES account(id),
       token_hash TEXT NOT NULL UNIQUE,
       csrf TEXT NOT NULL,
       expires_at INTEGER NOT NULL,
       created_at INTEGER NOT NULL)"
    "CREATE INDEX IF NOT EXISTS login_event_account ON login_event(account_id)"
    "CREATE INDEX IF NOT EXISTS admin_session_token ON admin_session(token_hash)"))

;; Schema v5 carries long-lived sessions: refresh tokens with rotation and
;; reuse detection. Only hashes rest here, the family id groups a login's
;; rotations, and `replaced_by` lets an operator follow a chain after the
;; fact. Expiry is per token; a chain stays alive only while it keeps
;; rotating.
(define schema-v5
  '("INSERT OR IGNORE INTO schema_version (version) VALUES (5)"
    "CREATE TABLE IF NOT EXISTS refresh_token (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       token_hash TEXT NOT NULL UNIQUE,
       family_id TEXT NOT NULL,
       account_id INTEGER NOT NULL REFERENCES account(id),
       client_id TEXT NOT NULL,
       scope TEXT NOT NULL,
       expires_at INTEGER NOT NULL,
       created_at INTEGER NOT NULL,
       revoked_at INTEGER,
       replaced_by TEXT)"
    "CREATE INDEX IF NOT EXISTS refresh_token_hash ON refresh_token(token_hash)"
    "CREATE INDEX IF NOT EXISTS refresh_token_family ON refresh_token(family_id)"
    "CREATE INDEX IF NOT EXISTS refresh_token_account ON refresh_token(account_id)"))

;; Schema v6 makes room for machine-to-machine callers. A client-credentials
;; token has no resource owner, so `account_id` must be nullable — SQLite
;; cannot relax a column in place, so the table is rebuilt once. And a client
;; now declares the scopes it may ask for, which is what keeps an M2M caller
;; from minting itself `offline_access`.
(define schema-v6
  '("INSERT OR IGNORE INTO schema_version (version) VALUES (6)"
    "CREATE TABLE IF NOT EXISTS access_token_v6 (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       token_hash TEXT NOT NULL UNIQUE,
       account_id INTEGER REFERENCES account(id),
       client_id TEXT NOT NULL,
       scope TEXT NOT NULL,
       expires_at INTEGER NOT NULL,
       created_at INTEGER NOT NULL)"
    "CREATE INDEX IF NOT EXISTS access_token_hash_v6 ON access_token_v6(token_hash)"))

;; Device authorization grants (RFC 8628). The device_code is a bearer
;; credential the polling device holds, so only its hash rests; the
;; user_code is short enough to be typed, so only its hash rests too and a
;; database copy cannot be turned into an approval page. `last_poll_at`
;; exists for one reason: telling an impatient client `slow_down` instead
;; of letting it hammer the token endpoint.
(define schema-v7
  '("INSERT OR IGNORE INTO schema_version (version) VALUES (7)"
    "CREATE TABLE IF NOT EXISTS device_code (
       device_code_hash TEXT PRIMARY KEY,
       user_code_hash TEXT NOT NULL UNIQUE,
       client_id TEXT NOT NULL,
       scope TEXT NOT NULL,
       account_id INTEGER,
       status TEXT NOT NULL,
       interval_seconds INTEGER NOT NULL,
       last_poll_at INTEGER,
       expires_at INTEGER NOT NULL,
       created_at INTEGER NOT NULL)"
    "CREATE INDEX IF NOT EXISTS device_code_expires ON device_code(expires_at)"))

(struct store (db sema))
(struct account (id email email-verified password-hash disabled admin))
;; `scope` is the allowlist this client may ask for: a user-facing client
;; asks within what its product shows, and a machine caller cannot mint
;; itself anything wider than what an operator registered.
(struct client (id redirect-uris secret-hash scope))
(struct auth-code (account-id redirect-uri scope nonce challenge method auth-time))
(struct access-token (account-id client-id scope expires-at))
;; One row per refresh token ever issued. `family_id` ties every rotation
;; of one login together so a replayed ancestor can burn the descendants,
;; and `revoked_at` marks both rotation and explicit revocation — the two
;; are indistinguishable on purpose: a rotation ancestor that comes back
;; is evidence of theft either way.
(struct refresh-token (account-id client-id scope family-id expires-at revoked?))
(struct audit-event (at kind account-id detail))
(struct login-event (at user-agent client-id))
(struct admin-session (account-id csrf expires-at))
;; One pending device authorization. `status` walks pending -> approved or
;; denied, and approved -> consumed exactly once, so the polling client can
;; only be handed tokens a single time.
(struct device-code (hash client-id scope account-id status interval
                     last-poll-at expires-at))

;; Predicates over the stored booleans (the struct accessors carry
;; the raw 0/1-converted booleans; these name the intent).
(define (account-email-verified? a) (account-email-verified a))
(define (account-disabled? a) (account-disabled a))
(define (account-admin? a) (account-admin a))

;; --- connection -------------------------------------------------------

(define (open-store! path #:log-sql? [log-sql? #f])
  (define db
    (sqlite3-connect #:database path #:mode 'create))
  (when log-sql?
    (query-exec db "PRAGMA journal_mode=WAL"))
  (for ([stmt (in-list schema-v1)])
    (query-exec db stmt))
  ;; v1 databases created before the secret column existed need the
  ;; column added; fresh databases already have it from schema-v1's
  ;; CREATE (which IF NOT EXISTS skips).
  (unless (member "client_secret_hash"
                  (for/list ([col (in-list
                                   (query-rows db "PRAGMA table_info(client)"))])
                    (vector-ref col 1)))
    (query-exec db "ALTER TABLE client ADD COLUMN client_secret_hash TEXT"))
  (for ([stmt (in-list schema-v2)])
    (query-exec db stmt))
  (for ([stmt (in-list schema-v3)])
    (query-exec db stmt))
  ;; v3 databases gain the admin flag on open; the column is additive and
  ;; existing accounts default to non-admin.
  (unless (member "is_admin"
                  (for/list ([col (in-list
                                   (query-rows db "PRAGMA table_info(account)"))])
                    (vector-ref col 1)))
    (query-exec db "ALTER TABLE account ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0"))
  (for ([stmt (in-list schema-v4)])
    (query-exec db stmt))
  (for ([stmt (in-list schema-v5)])
    (query-exec db stmt))
  ;; v6: the client scope allowlist is additive; existing clients keep the
  ;; one scope they could already obtain.
  (unless (member "scope"
                  (for/list ([col (in-list
                                   (query-rows db "PRAGMA table_info(client)"))])
                    (vector-ref col 1)))
    (query-exec db "ALTER TABLE client ADD COLUMN scope TEXT NOT NULL DEFAULT 'openid'"))
  (for ([stmt (in-list schema-v6)])
    (query-exec db stmt))
  ;; v6: access tokens lose their NOT NULL on account_id. Rebuilding is the
  ;; only way in SQLite; the copy preserves ids so nothing else has to
  ;; renumber. A database already at v6 leaves the new table empty, so the
  ;; copy is skipped by the emptiness check.
  (define account-notnull?
    (for/or ([col (in-list (query-rows db "PRAGMA table_info(access_token)"))])
      (and (equal? (vector-ref col 1) "account_id")
           (= 1 (vector-ref col 3)))))
  (when account-notnull?
    (query-exec db "INSERT INTO access_token_v6 (id, token_hash, account_id,
                                                client_id, scope, expires_at, created_at)
                    SELECT id, token_hash, account_id, client_id, scope,
                           expires_at, created_at FROM access_token")
    (query-exec db "DROP TABLE access_token")
    (query-exec db "ALTER TABLE access_token_v6 RENAME TO access_token")
    (query-exec db "CREATE INDEX IF NOT EXISTS access_token_hash ON access_token(token_hash)"))
  ;; Whatever the path above took, the staging table does not outlive this
  ;; open: at v6 it is dropped empty, after a rebuild it has been renamed.
  (query-exec db "DROP INDEX IF EXISTS access_token_hash_v6")
  (query-exec db "DROP TABLE IF EXISTS access_token_v6")
  (for ([stmt (in-list schema-v7)])
    (query-exec db stmt))
  (define version
    (query-value db "SELECT MAX(version) FROM schema_version"))
  (unless (= version 7)
    (error 'open-store! "unsupported store schema version ~a" version))
  (store db (make-semaphore 1)))

;; Every statement runs under the connection semaphore: one writer,
;; no interleaved transactions.
(define (call/store st thunk)
  (call-with-semaphore (store-sema st) thunk))

(define (exec st sql . params)
  (call/store st (lambda () (apply query-exec (store-db st) sql params))))

(define (one st sql . params)
  (call/store st (lambda () (apply query-maybe-row (store-db st) sql params))))

;; --- accounts ---------------------------------------------------------

(define (row->account row)
  (define password-hash (vector-ref row 3))
  (account (vector-ref row 0)
           (vector-ref row 1)
           (= 1 (vector-ref row 2))
           (if (sql-null? password-hash) #f password-hash)
           (= 1 (vector-ref row 4))
           (= 1 (vector-ref row 5))))

;; The account column list, so every read agrees on the shape row->account
;; expects (a select that forgets is_admin would silently default admin to
;; #f, which is the wrong way to be wrong).
(define account-columns "id, email, email_verified, password_hash, disabled, is_admin")

(define (store-account-add! st email password-hash)

  (exec st "INSERT INTO account (email, password_hash, created_at) VALUES (?, ?, ?)"
        (string-downcase (string-trim email))
        (or password-hash sql-null)
        (current-seconds))
  (query-value (store-db st) "SELECT last_insert_rowid()"))

(define (store-account-by-email st email)
  (define row
    (one st (string-append "SELECT " account-columns " FROM account WHERE email = ?")
         (string-downcase (string-trim email))))
  (and row (row->account row)))

(define (store-account-by-id st id)
  (define row
    (one st (string-append "SELECT " account-columns " FROM account WHERE id = ?") id))
  (and row (row->account row)))

(define (store-account-set-password-hash! st id hash)
  (exec st "UPDATE account SET password_hash = ? WHERE id = ?" hash id))

(define (store-account-set-email-verified! st id)
  (exec st "UPDATE account SET email_verified = 1 WHERE id = ?" id))

(define (store-account-set-disabled! st id disabled?)
  (exec st "UPDATE account SET disabled = ? WHERE id = ?" (if disabled? 1 0) id))

;; Administration read-back: the CLI lists accounts in email order (the
;; unique key), not insertion order.
(define (store-account-list st)
  (for/list ([row (in-list
                   (call/store
                    st
                    (lambda ()
                      (query-rows (store-db st)
                                  (string-append "SELECT " account-columns
                                                 " FROM account ORDER BY email")))))])
    (row->account row)))

;; The admin flag is the console's only authorization decision; it is set
;; from the CLI, never from the web surface.
(define (store-account-set-admin! st id admin?)
  (exec st "UPDATE account SET is_admin = ? WHERE id = ?"
        (if admin? 1 0) id))

;; Changing the address moves the login identity. Duplicates are left to
;; the UNIQUE constraint: whether a collision is an error to report or
;; two accounts to merge is the caller's decision, not this layer's.
(define (store-account-set-email! st id email)
  (exec st "UPDATE account SET email = ? WHERE id = ?"
        (string-downcase (string-trim email)) id))

;; Deleting an account also removes the rows that would otherwise outlive
;; it: live email codes, authorization codes and access tokens. Audit
;; rows stay — they are the record that the account existed — and keep
;; the numeric id; nothing joins back to it.
(define (store-account-delete! st id)
  (call/store
   st
   (lambda ()
     (for ([table (in-list '("email_code" "auth_code" "access_token"
                             "login_event" "admin_session"))])
       (query-exec (store-db st)
                   (string-append "DELETE FROM " table " WHERE account_id = ?")
                   id))
     (query-exec (store-db st) "DELETE FROM account WHERE id = ?" id))))

;; --- email codes ------------------------------------------------------

(define (store-code-add! st account-id purpose code-hash expires-at)
  (exec st "INSERT INTO email_code (account_id, purpose, code_hash, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)"
        account-id purpose code-hash expires-at (current-seconds)))

;; Consume is atomic: the UPDATE only matches unused, unexpired rows
;; of the right purpose, so concurrent redemptions cannot double-spend.
(define (store-code-consume! st account-id purpose code-hash now)
  (= 1
     (query-exec-count
      st
      "UPDATE email_code SET used_at = ?
        WHERE id = (SELECT id FROM email_code
                     WHERE account_id = ? AND purpose = ? AND code_hash = ?
                       AND used_at IS NULL AND expires_at > ?
                     ORDER BY id DESC LIMIT 1)"
      now account-id purpose code-hash now)))

;; query-exec-count helper: sqlite3_changes after the update.
(define (query-exec-count st sql . params)
  (call/store
   st
   (lambda ()
     (apply query-exec (store-db st) sql params)
     (query-value (store-db st) "SELECT changes()"))))

;; One scalar cell (counts, single-column lookups) under the same lock.
(define (query-scalar st sql . params)
  (call/store st (lambda () (apply query-value (store-db st) sql params))))

;; --- throttle ---------------------------------------------------------

;; Sliding-ish window: a fresh window starts when the recorded window
;; is older than window-seconds. Returns the hit count after this one.
(define (store-throttle-hit! st key window-seconds limit)
  (define now (current-seconds))
  (call/store
   st
   (lambda ()
     (define row
       (query-maybe-row (store-db st)
                        "SELECT count, window_started FROM throttle WHERE key = ?" key))
     (cond
       [(not row)
        (query-exec (store-db st)
                    "INSERT INTO throttle (key, count, window_started) VALUES (?, 1, ?)"
                    key now)
        1]
       [(> (- now (vector-ref row 1)) window-seconds)
        (query-exec (store-db st)
                    "UPDATE throttle SET count = 1, window_started = ? WHERE key = ?"
                    now key)
        1]
       [else
        (query-exec (store-db st)
                    "UPDATE throttle SET count = count + 1 WHERE key = ?" key)
        (add1 (vector-ref row 0))]))))

(define (store-throttle-reset! st key)
  (exec st "DELETE FROM throttle WHERE key = ?" key))

;; --- audit ------------------------------------------------------------

(define (store-audit-add! st kind account-id detail)
  (exec st "INSERT INTO audit (at, kind, account_id, detail) VALUES (?, ?, ?, ?)"
        (current-seconds) kind
        (or account-id sql-null)
        (or detail sql-null)))

;; Newest first, optionally narrowed by kind and account. The operations
;; runbook reads this, so the order is the answer and the limit bounds
;; the blast radius of a typo.
(define (store-audit-list st #:kind [kind #f] #:account-id [account-id #f]
                          #:limit [limit 500])
  (define conditions
    (append (if kind (list "kind = ?") '())
            (if account-id (list "account_id = ?") '())))
  (define sql
    (string-append "SELECT at, kind, account_id, detail FROM audit"
                   (if (null? conditions)
                       ""
                       (string-append " WHERE " (string-join conditions " AND ")))
                   " ORDER BY id DESC LIMIT ?"))
  (define params
    (append (if kind (list kind) '())
            (if account-id (list account-id) '())
            (list limit)))
  (for/list ([row (in-list
                   (call/store
                    st
                    (lambda ()
                      (apply query-rows (store-db st) sql params))))])
    (audit-event (vector-ref row 0)
                 (vector-ref row 1)
                 (let ([a (vector-ref row 2)]) (if (sql-null? a) #f a))
                 (let ([d (vector-ref row 3)]) (if (sql-null? d) #f d)))))

;; --- clients ----------------------------------------------------------

;; Confidential clients carry a server-generated high-entropy secret;
;; only its sha256 hex rests here (no salt needed at that entropy).
(define (store-client-add! st client-id redirect-uris #:secret [secret #f]
                           #:scope [scope "openid"])
  (exec st "INSERT INTO client (client_id, redirect_uris, client_secret_hash, scope)
            VALUES (?, ?, ?, ?)"
        client-id (string-join redirect-uris " ")
        (or (and secret (client-secret->hash secret)) sql-null)
        scope))

(define (client-secret->hash secret)
  (apply string-append
         (for/list ([b (in-bytes (jose:sha256 (string->bytes/utf-8 secret)))])
           (define h (number->string b 16))
           (if (= 1 (string-length h)) (string-append "0" h) h))))

;; Rotation replaces the hash in one statement: a half-rotated client (two
;; live secrets) would be a window an operator cannot see. Passing #f turns
;; the client public, which is the same edit in the other direction.
(define (store-client-set-secret! st client-id secret)
  (query-exec-count
   st "UPDATE client SET client_secret_hash = ? WHERE client_id = ?"
   (or (and secret (client-secret->hash secret)) sql-null)
   client-id))

(define (store-client-set-scope! st client-id scope)
  (query-exec-count st "UPDATE client SET scope = ? WHERE client_id = ?"
                    scope client-id))

;; Deleting a client takes everything it could still spend: its codes,
;; its bearer tokens and its refresh families. Leaving those behind would
;; mean a deregistered product keeps working until the tokens age out.
(define (store-client-delete! st client-id)
  (call/store
   st
   (lambda ()
     (define db (store-db st))
     (query-exec db "DELETE FROM auth_code WHERE client_id = ?" client-id)
     (query-exec db "DELETE FROM access_token WHERE client_id = ?" client-id)
     (query-exec db "UPDATE refresh_token SET revoked_at = ?
                      WHERE client_id = ? AND revoked_at IS NULL"
                 (current-seconds) client-id)
     (query-exec db "DELETE FROM client WHERE client_id = ?" client-id))))

(define (store-client-lookup st client-id)
  (define row
    (one st "SELECT client_id, redirect_uris, client_secret_hash, scope
              FROM client WHERE client_id = ?"
         client-id))
  (and row
       (client (vector-ref row 0)
               (string-split (vector-ref row 1) " ")
               (if (sql-null? (vector-ref row 2))
                   #f
                   (vector-ref row 2))
               (vector-ref row 3))))

;; Every registered relying party, in client-id order. Secrets are hashed
;; at rest, so a listing can only report whether one exists.
(define (store-client-list st)
  (for/list ([row (in-list
                   (call/store
                    st
                    (lambda ()
                      (query-rows (store-db st)
                                  "SELECT client_id, redirect_uris, client_secret_hash, scope
                                     FROM client ORDER BY client_id"))))])
    (client (vector-ref row 0)
            (string-split (vector-ref row 1) " ")
            (if (sql-null? (vector-ref row 2)) #f (vector-ref row 2))
            (vector-ref row 3))))

;; --- authorization codes ---------------------------------------------

(define (store-auth-code-add! st account-id client-id redirect-uri scope
                              nonce challenge method auth-time expires-at
                              code-hash)
  (exec st "INSERT INTO auth_code (code_hash, account_id, client_id,
                                    redirect_uri, scope, nonce,
                                    code_challenge, code_challenge_method,
                                    auth_time, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        code-hash account-id client-id redirect-uri scope
        (or nonce sql-null) challenge method auth-time expires-at
        (current-seconds)))

;; Atomic single spend, the email-code pattern: select the newest
;; matching live row, then flip it with a conditional UPDATE whose
;; change count decides the outcome (concurrent redemptions cannot
;; both win).
(define (store-auth-code-consume! st code-hash client-id now)
  (call/store
   st
   (lambda ()
     (define row
       (query-maybe-row
        (store-db st)
        "SELECT id, account_id, redirect_uri, scope, nonce,
                code_challenge, code_challenge_method, auth_time
           FROM auth_code
          WHERE code_hash = ? AND client_id = ?
            AND used_at IS NULL AND expires_at > ?
          ORDER BY id DESC LIMIT 1"
        code-hash client-id now))
     (cond
       [(not row) #f]
       [else
        (query-exec (store-db st)
                    "UPDATE auth_code SET used_at = ?
                      WHERE id = ? AND used_at IS NULL"
                    now (vector-ref row 0))
        (and (= 1 (query-value (store-db st) "SELECT changes()"))
             (auth-code (vector-ref row 1)
                        (vector-ref row 2)
                        (vector-ref row 3)
                        (if (sql-null? (vector-ref row 4)) #f (vector-ref row 4))
                        (vector-ref row 5)
                        (vector-ref row 6)
                        (vector-ref row 7)))]))))

;; --- access tokens ----------------------------------------------------

;; `account-id` is #f for a client-credentials token: the caller is the
;; resource owner, so there is no user row to point at.
(define (store-access-token-add! st token-hash account-id client-id scope
                                expires-at)
  (exec st "INSERT INTO access_token (token_hash, account_id, client_id,
                                      scope, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?)"
        token-hash (or account-id sql-null) client-id scope expires-at
        (current-seconds)))

;; SQLite hands a NULL back as sql-null; callers compare against #f for "no
;; user behind this token".
(define (column->maybe v)
  (if (sql-null? v) #f v))

(define (store-access-token-lookup st token-hash now)
  (define row
    (one st "SELECT account_id, client_id, scope, expires_at FROM access_token
              WHERE token_hash = ? AND expires_at > ?"
         token-hash now))
  (and row (access-token (column->maybe (vector-ref row 0))
                         (vector-ref row 1)
                         (vector-ref row 2)
                         (vector-ref row 3))))

;; --- refresh tokens ---------------------------------------------------

;; The hash is the whole credential: the token itself exists only in the
;; RP's storage and in the one response that carried it.
(define (store-refresh-token-add! st token-hash family-id account-id
                                  client-id scope expires-at)
  (exec st "INSERT INTO refresh_token (token_hash, family_id, account_id,
                                       client_id, scope, expires_at,
                                       created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)"
        token-hash family-id account-id client-id scope expires-at
        (current-seconds)))

;; Expired rows still answer: the caller needs to tell "unknown" from
;; "this was issued once and its life ran out", and a revoked row must
;; reach the reuse detector rather than look like a typo.
(define (store-refresh-token-lookup st token-hash now)
  (define row
    (one st "SELECT account_id, client_id, scope, family_id, expires_at,
                    revoked_at
              FROM refresh_token WHERE token_hash = ?"
         token-hash))
  (and row
       (refresh-token (vector-ref row 0)
                      (vector-ref row 1)
                      (vector-ref row 2)
                      (vector-ref row 3)
                      (vector-ref row 4)
                      (not (sql-null? (vector-ref row 5))))))

;; Compare-and-set on the revoked marker: exactly one caller can consume a
;; live token, so two racing replays of the same value cannot both mint a
;; successor. Returns #f when the row was already spent. `now` is ignored
;; for the marker itself; expiry is decided by the caller after lookup.
(define (store-refresh-token-consume! st token-hash now)
  (= 1 (query-exec-count
        st "UPDATE refresh_token SET revoked_at = ?
             WHERE token_hash = ? AND revoked_at IS NULL"
        now token-hash)))
;; Records which successor replaced a rotated token, so an operator can
;; follow the chain after an incident. Purely forensic.
(define (store-refresh-token-link! st token-hash successor-hash)
  (exec st "UPDATE refresh_token SET replaced_by = ? WHERE token_hash = ?"
        successor-hash token-hash))

(define (store-refresh-token-revoke-family! st family-id)
  (query-exec-count
   st "UPDATE refresh_token SET revoked_at = ?
        WHERE family_id = ? AND revoked_at IS NULL"
   (current-seconds) family-id))

;; Live means "usable at `now`": unspent and inside its window. The caller
;; supplies the clock so the suite can reason about expiry without sleeping.
(define (store-refresh-token-live-count st account-id now)
  (query-scalar
   st "SELECT COUNT(*) FROM refresh_token
        WHERE account_id = ? AND revoked_at IS NULL AND expires_at > ?"
   account-id now))

;; RFC 7009: revoking a refresh token revokes the family it belongs to, and
;; only when the caller is the client it was issued to. A mismatch is not an
;; error — the endpoint always answers 200 — so it simply touches nothing.
(define (store-refresh-token-revoke! st token-hash client-id)
  (query-exec-count
   st "UPDATE refresh_token SET revoked_at = ?
        WHERE client_id = ? AND revoked_at IS NULL
          AND family_id = (SELECT family_id FROM refresh_token
                            WHERE token_hash = ? AND client_id = ?)"
   (current-seconds) client-id token-hash client-id))

(define (store-access-token-revoke! st token-hash client-id)
  (query-exec-count
   st "DELETE FROM access_token WHERE token_hash = ? AND client_id = ?"
   token-hash client-id))

;; --- signing keys -----------------------------------------------------

;; Newest first: the service builds the ring so the first key signs
;; and the rest keep verifying (tokens.rkt rotation window).
(define (store-signing-keys st)
  (for/list ([row (in-list
                   (call/store
                    st
                    (lambda ()
                      (query-rows (store-db st)
                                  "SELECT kid, seed FROM signing_key ORDER BY id DESC"))))])
    (cons (vector-ref row 0) (vector-ref row 1))))

(define (store-signing-key-add! st kid seed)
  (exec st "INSERT INTO signing_key (kid, seed, created_at) VALUES (?, ?, ?)"
        kid seed (current-seconds)))

;; Rotation bookkeeping: kid plus creation time, newest first, so an
;; operator can see which key signs today and which ones are only inside
;; their overlap window.
(define (store-signing-key-list st)
  (for/list ([row (in-list
                   (call/store
                    st
                    (lambda ()
                      (query-rows (store-db st)
                                  "SELECT kid, created_at FROM signing_key
                                    ORDER BY id DESC"))))])
    (cons (vector-ref row 0) (vector-ref row 1))))

;; Retiring ends a key's overlap window: tokens it signed stop validating
;; (relying parties refetch JWKS, the retired kid simply disappears). The
;; caller must keep at least one key — that check lives in the CLI.
(define (store-signing-key-retire! st kid)
  (exec st "DELETE FROM signing_key WHERE kid = ?" kid))

;; --- login events (the "your devices" screen) -------------------------

(define (store-login-event-add! st account-id user-agent client-id)
  (exec st "INSERT INTO login_event (account_id, at, user_agent, client_id)
            VALUES (?, ?, ?, ?)"
        account-id (current-seconds)
        (or user-agent sql-null) (or client-id sql-null)))

;; Newest first: the account page reads the top rows only, and a million
;; historical logins are not interesting to the owner of one account.
(define (store-login-events st account-id #:limit [limit 20])
  (for/list ([row (in-list
                   (call/store
                    st
                    (lambda ()
                      (query-rows (store-db st)
                                  "SELECT at, user_agent, client_id FROM login_event
                                    WHERE account_id = ? ORDER BY id DESC LIMIT ?"
                                  account-id limit))))])
    (login-event (vector-ref row 0)
                 (let ([ua (vector-ref row 1)]) (if (sql-null? ua) #f ua))
                 (let ([cid (vector-ref row 2)]) (if (sql-null? cid) #f cid)))))

;; "Sign out everywhere": every bearer token of the account stops working
;; now (already-issued ID tokens keep their 5-minute life, which is the
;; accepted cost of stateless tokens). Refresh tokens go with them —
;; leaving them behind would let the next refresh walk straight back in.
;; Returns how many credentials were dropped.
(define (store-account-tokens-revoke! st account-id)
  (+ (query-exec-count
      st "DELETE FROM access_token WHERE account_id = ?" account-id)
     (query-exec-count
      st "UPDATE refresh_token SET revoked_at = ?
           WHERE account_id = ? AND revoked_at IS NULL"
      (current-seconds) account-id)))

;; --- admin console sessions -------------------------------------------

(define (store-admin-session-add! st account-id token-hash csrf expires-at)
  (exec st "INSERT INTO admin_session (account_id, token_hash, csrf,
                                       expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)"
        account-id token-hash csrf expires-at (current-seconds)))

(define (store-admin-session-lookup st token-hash now)
  (define row
    (one st "SELECT account_id, csrf, expires_at FROM admin_session
              WHERE token_hash = ? AND expires_at > ?"
         token-hash now))
  (and row (admin-session (vector-ref row 0) (vector-ref row 1)
                          (vector-ref row 2))))

(define (store-admin-session-delete! st token-hash)
  (exec st "DELETE FROM admin_session WHERE token_hash = ?" token-hash))

;; --- device grants ----------------------------------------------------
;; RFC 8628. Two credentials guard one authorization: the device_code the
;; polling device keeps, and the user_code a person types on another
;; screen. Both rest as hashes, so a copy of the database yields neither an
;; approval page nor tokens.

(define device-code-columns
  "device_code_hash, client_id, scope, account_id, status, interval_seconds,
   last_poll_at, expires_at")

(define (device-code-from-row row)
  (and row
       (device-code (vector-ref row 0) (vector-ref row 1) (vector-ref row 2)
                    (column->maybe (vector-ref row 3))
                    (string->symbol (vector-ref row 4))
                    (vector-ref row 5) (column->maybe (vector-ref row 6))
                    (vector-ref row 7))))

(define (store-device-code-add! st device-hash user-hash client-id scope
                                interval now expires-at)
  (exec st "INSERT INTO device_code (device_code_hash, user_code_hash, client_id,
                                     scope, status, interval_seconds, expires_at,
                                     created_at)
            VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)"
        device-hash user-hash client-id scope interval expires-at now))

(define (store-device-code-by-user-code st user-hash)
  (device-code-from-row
   (one st (format "SELECT ~a FROM device_code WHERE user_code_hash = ?"
                   device-code-columns)
        user-hash)))

(define (store-device-code-lookup st device-hash)
  (device-code-from-row
   (one st (format "SELECT ~a FROM device_code WHERE device_code_hash = ?"
                   device-code-columns)
        device-hash)))

;; Approval is the only transition into `approved`, and it is refused once
;; the grant expired: a code that outlived its window must not come back to
;; life because someone typed it late.
(define (store-device-code-approve! st device-hash account-id now)
  (query-exec-count
   st "UPDATE device_code SET status = 'approved', account_id = ?
        WHERE device_code_hash = ? AND status = 'pending' AND expires_at > ?"
   account-id device-hash now))

(define (store-device-code-deny! st device-hash now)
  (query-exec-count
   st "UPDATE device_code SET status = 'denied'
        WHERE device_code_hash = ? AND status = 'pending' AND expires_at > ?"
   device-hash now))

(define (store-device-code-touch! st device-hash now)
  (exec st "UPDATE device_code SET last_poll_at = ? WHERE device_code_hash = ?"
        now device-hash))

;; RFC 8628 section 3.5: a poll that arrives too early earns `slow_down`
;; and a longer interval for the rest of the grant's life, so a client that
;; keeps its rhythm does not keep getting told off.
(define (store-device-code-slow-down! st device-hash now step)
  (query-exec-count
   st "UPDATE device_code SET last_poll_at = ?, interval_seconds = interval_seconds + ?
        WHERE device_code_hash = ?"
   now step device-hash))

;; The single-use step: only one caller can move `approved` to `consumed`,
;; so two polls racing for the same grant cannot both get tokens. The guard
;; lives in the UPDATE itself rather than in a read-then-write pair, and the
;; row is read back afterwards for the account and scope it carried.
(define (store-device-code-consume! st device-hash now)
  (call/store
   st
   (lambda ()
     (define db (store-db st))
     (query-exec db "UPDATE device_code SET status = 'consumed'
                      WHERE device_code_hash = ? AND status = 'approved'
                        AND expires_at > ?"
                 device-hash now)
     (and (> (query-value db "SELECT changes()") 0)
          (device-code-from-row
           (query-maybe-row db
                            (format "SELECT ~a FROM device_code WHERE device_code_hash = ?"
                                    device-code-columns)
                            device-hash))))))


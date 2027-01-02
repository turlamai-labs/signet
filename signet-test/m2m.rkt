#lang racket/base

;; Machine-to-machine tokens (RFC 6749 section 4.4). The properties that
;; matter for a product that lets a service call another service: only a
;; confidential client can speak for itself, the scope it gets is bounded by
;; what an operator registered, the token carries no refresh half, and it
;; never resolves to a user.

(require rackunit racket/string racket/list racket/file db
         (prefix-in f: "../signet/flow.rkt")
         (prefix-in st: "../signet/store.rkt")
         "../signet/private/tmp.rkt"
         (prefix-in pw: "../signet/password.rkt")
         (prefix-in tok: "../signet/tokens.rkt")
         (prefix-in cd: "../signet/codes.rkt")
         (prefix-in m: "../signet/mail.rkt")
         (prefix-in h: "../signet/http.rkt"))

(define issuer "https://id.example.com")
(define ring (tok:make-keyring (list (tok:make-signet-key))))
(define secret "s3cret-32-bytes-aaaaaaaaaaaaaa")

(define (make-world #:scope [scope "openid"] #:secret [client-secret secret])
  (define store (st:open-store! (fresh-db-path "signet-m2m-test")))
  (st:store-client-add! store "svc" '() #:secret client-secret #:scope scope)
  store)

(define (m2m store #:now [now 2000000] #:secret [client-secret secret]
             #:scope [scope #f] #:client [client "svc"])
  (f:token-exchange! store ring issuer client client-secret
                     (append
                      `(("grant_type" . "client_credentials"))
                      (if scope `(("scope" . ,scope)) '()))
                     #:now now))

;; --- issuance ---------------------------------------------------------

(let ([store (make-world #:scope "openid email")])
  (define issued (m2m store))
  (check-pred f:token-success? issued)
  (check-true (string? (f:token-success-access-token issued)))
  (check-equal? (f:token-success-expires-in issued) f:access-token-ttl-seconds)
  ;; No refresh half and no ID token: there is no user to assert anything
  ;; about, and a machine can simply ask again when the hour is up.
  (check-false (f:token-success-refresh-token issued))
  (check-false (f:token-success-id-token issued))
  ;; Asked for nothing, it gets exactly what the operator registered.
  (check-equal? (f:token-success-scope issued) "openid email"))

(let ([store (make-world #:scope "openid email")])
  (define issued (m2m store #:scope "email"))
  (check-pred f:token-success? issued)
  (check-equal? (f:token-success-scope issued) "email"))

;; --- the scope allowlist is the bound --------------------------------

(let ([store (make-world #:scope "openid")])
  ;; Widen beyond the registration and nothing is issued.
  (define widened (m2m store #:scope "openid offline_access"))
  (check-pred f:oauth-failure? widened)
  (check-equal? (f:oauth-failure-error widened) "invalid_scope")
  (check-equal? (f:oauth-failure-status widened) 400)
  ;; A scope that exists but belongs to another product is equally refused.
  (check-equal? (f:oauth-failure-error (m2m store #:scope "admin"))
                "invalid_scope"))

;; --- who may ask -----------------------------------------------------

;; A public client has no secret, so it cannot be trusted to speak for
;; itself; the grant is refused rather than issued without a credential.
(let ([store (make-world #:secret #f #:scope "openid")])
  (define refused (m2m store #:secret #f))
  (check-pred f:oauth-failure? refused)
  (check-equal? (f:oauth-failure-status refused) 401)
  (check-equal? (f:oauth-failure-error refused) "invalid_client"))

(let ([store (make-world #:scope "openid")])
  (check-equal? (f:oauth-failure-error (m2m store #:secret "wrong"))
                "invalid_client")
  (check-equal? (f:oauth-failure-error (m2m store #:client "nobody"))
                "invalid_client")
  (check-equal? (f:oauth-failure-error
                 (f:token-exchange! store ring issuer "" #f
                                    '(("grant_type" . "client_credentials"))))
                "invalid_client"))

;; --- what such a token is worth --------------------------------------

(let ([store (make-world #:scope "openid email")])
  (define issued (m2m store))
  (define access-token (f:token-success-access-token issued))
  ;; It is a real bearer: introspection reports it, with the client as the
  ;; subject.
  (define doc (f:introspect store "svc" secret access-token #:now 2000010))
  (check-equal? (hash-ref doc 'active) #t)
  (check-equal? (hash-ref doc 'sub) "svc")
  (check-equal? (hash-ref doc 'client_id) "svc")
  (check-equal? (hash-ref doc 'scope) "openid email")
  (check-equal? (hash-ref doc 'exp) (+ 2000000 f:access-token-ttl-seconds))
  ;; But it is not a user: userinfo has nothing to say about it, and says
  ;; nothing rather than inventing a subject.
  (check-false (f:userinfo store access-token #:now 2000010))
  ;; Revocation reaches it like any other bearer.
  (check-eq? (f:revoke! store "svc" secret access-token) 'ok)
  (check-equal? (hash-ref (f:introspect store "svc" secret access-token
                                        #:now 2000020)
                          'active)
                #f))

;; The wire document omits what does not exist instead of sending nulls.
(let ([store (make-world #:scope "openid")])
  (define issued (m2m store))
  (define doc (h:token-success-document
               (f:token-success-access-token issued) "Bearer"
               (f:token-success-expires-in issued)
               (f:token-success-id-token issued)
               #:scope (f:token-success-scope issued)
               #:refresh-token (f:token-success-refresh-token issued)))
  (check-equal? (hash-ref doc 'scope) "openid")
  (check-false (hash-has-key? doc 'id_token))
  (check-false (hash-has-key? doc 'refresh_token)))

;; --- the schema migration --------------------------------------------

;; A v5 database has access_token.account_id NOT NULL. Opening it with this
;; build must rebuild the table without losing the rows already in it, and
;; existing clients must keep a usable scope allowlist.
(define (v5-database path)
  (define db (sqlite3-connect #:database path #:mode 'create))
  (for ([stmt (in-list
               '("CREATE TABLE schema_version (version INTEGER NOT NULL)"
                 "INSERT INTO schema_version (version) VALUES (5)"
                 "CREATE TABLE account (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL UNIQUE,
                    email_verified INTEGER NOT NULL,
                    password_hash TEXT,
                    disabled INTEGER NOT NULL DEFAULT 0,
                    is_admin INTEGER NOT NULL DEFAULT 0)"
                 "CREATE TABLE client (
                    client_id TEXT PRIMARY KEY,
                    redirect_uris TEXT NOT NULL,
                    client_secret_hash TEXT)"
                 "CREATE TABLE access_token (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_hash TEXT NOT NULL UNIQUE,
                    account_id INTEGER NOT NULL REFERENCES account(id),
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL)"
                 "CREATE INDEX access_token_hash ON access_token(token_hash)"
                 "INSERT INTO account (email, email_verified, password_hash)
                    VALUES ('old@example.com', 0, 'x')"
                 "INSERT INTO client (client_id, redirect_uris)
                    VALUES ('legacy', 'https://legacy.example.com/cb')"
                 "INSERT INTO access_token (token_hash, account_id, client_id,
                                            scope, expires_at, created_at)
                    VALUES ('deadbeef', 1, 'legacy', 'openid', 4000000, 1000)"))])
    (query-exec db stmt))
  (disconnect db)
  (void))

(let* ([path (fresh-db-path "signet-m2m-migration")])
  (v5-database path)
  (define store (st:open-store! path))
  ;; The row survived the rebuild, at its old id.
  (define row (st:store-access-token-lookup store "deadbeef" 2000000))
  (check-pred st:access-token? row)
  (check-equal? (st:access-token-account-id row) 1)
  (check-equal? (st:access-token-client-id row) "legacy")
  ;; And the same table now takes a token with no account.
  (st:store-access-token-add! store "noaccount" #f "svc" "openid" 4000000)
  (define m2m-row (st:store-access-token-lookup store "noaccount" 2000000))
  (check-false (st:access-token-account-id m2m-row))
  ;; An existing client keeps the scope it could already obtain, and can
  ;; now be registered for more.
  (define legacy-client (st:store-client-lookup store "legacy"))
  (check-equal? (st:client-scope legacy-client) "openid"))

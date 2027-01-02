#lang racket/base

;; Long-lived sessions: refresh tokens that rotate on every use, remember
;; which login they belong to, and burn the whole family when a spent value
;; comes back. The store keeps hashes only; the tests below therefore pass
;; the raw values around and never look them up by anything but their hash.

(require rackunit racket/string racket/list
         (prefix-in f: "../signet/flow.rkt")
         (prefix-in st: "../signet/store.rkt")
         "../signet/private/tmp.rkt"
         (prefix-in pw: "../signet/password.rkt")
         (prefix-in tok: "../signet/tokens.rkt")
         (prefix-in cd: "../signet/codes.rkt")
         (prefix-in m: "../signet/mail.rkt")
         (prefix-in h: "../signet/http.rkt"))

(define issuer "https://id.example.com")
(define redirect-uri "https://app.example.com/cb")
(define verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(define challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
(define ring (tok:make-keyring (list (tok:make-signet-key))))

(define (params-with-scope scope)
  `(("client_id" . "app")
    ("redirect_uri" . ,redirect-uri)
    ("response_type" . "code")
    ("scope" . ,scope)
    ("state" . "st-1")
    ("code_challenge" . ,challenge)
    ("code_challenge_method" . "S256")))

(define (make-world #:secret [secret #f])
  (define store (st:open-store! (fresh-db-path "signet-refresh-test")))
  (st:store-client-add! store "app" (list redirect-uri) #:secret secret)
  (define account-id
    (st:store-account-add!
     store "user@example.com"
     (pw:password-hash-encode (pw:hash-password "correct horse"
                                               #:iterations 1000))))
  (values store account-id))

;; One full login, returning the authorization code for a given scope.
(define (code-for store scope #:now [now 2000000])
  (define ar (f:authorize-request-validate store (params-with-scope scope)))
  (unless (f:auth-request? ar) (error 'code-for "authorize rejected ~a" scope))
  (define result (f:login! store ring "user@example.com" "correct horse" #f ar
                           #:now now))
  (unless (f:code-redirect? result) (error 'code-for "login failed"))
  (f:code-redirect-code result))

(define (exchange-code store code #:now [now 2000000] #:secret [secret #f]
                       #:client [client "app"])
  (f:token-exchange! store ring issuer client secret
                     `(("grant_type" . "authorization_code")
                       ("code" . ,code)
                       ("redirect_uri" . ,redirect-uri)
                       ("code_verifier" . ,verifier))
                     #:now now))

(define (refresh store token #:now [now 2000010] #:secret [secret #f]
                 #:scope [scope #f] #:client [client "app"])
  (f:token-exchange! store ring issuer client secret
                     (append
                      `(("grant_type" . "refresh_token")
                        ("refresh_token" . ,token))
                      (if scope `(("scope" . ,scope)) '()))
                     #:now now))

;; --- issuance ---------------------------------------------------------

(let*-values ([(store account-id) (make-world)]
              [(issued) (exchange-code store (code-for store "openid email offline_access"))])
  (check-pred f:token-success? issued)
  (check-equal? (f:token-success-scope issued) "openid email offline_access")
  (check-true (string? (f:token-success-id-token issued)))
  (define refresh-token (f:token-success-refresh-token issued))
  (check-true (and (string? refresh-token)
                   (regexp-match? #px"^[A-Za-z0-9_-]{43}$" refresh-token)))
  ;; Only the hash rests in the store.
  (check-not-false (st:store-refresh-token-lookup
                    store (cd:sha256-hex refresh-token) 2000000))
  (check-false (st:store-refresh-token-lookup store refresh-token 2000000))
  (check-equal? (st:store-refresh-token-live-count store account-id 2000010) 1)
  ;; The response document carries both halves and echoes the grant.
  (define doc (h:token-success-document
               (f:token-success-access-token issued) "Bearer"
               (f:token-success-expires-in issued)
               (f:token-success-id-token issued)
               #:scope (f:token-success-scope issued)
               #:refresh-token refresh-token))
  (check-equal? (hash-ref doc 'refresh_token) refresh-token)
  (check-equal? (hash-ref doc 'scope) "openid email offline_access"))

;; Without offline_access no long-lived half is issued at all.
(let*-values ([(store _) (make-world)]
              [(issued) (exchange-code store (code-for store "openid email"))])
  (check-pred f:token-success? issued)
  (check-false (f:token-success-refresh-token issued)))

;; Unsupported scopes are refused at the authorize endpoint, before any code
;; is minted, so an RP learns its mistake instead of receiving a thin token.
(let-values ([(store _) (make-world)])
  (define refused
    (f:authorize-request-validate store
                                  (params-with-scope "openid profile admin")))
  (check-pred f:authorize-failure? refused))

;; --- rotation ---------------------------------------------------------

(let*-values ([(store account-id) (make-world)]
              [(first) (exchange-code store (code-for store "openid email offline_access"))])
  (define first-refresh (f:token-success-refresh-token first))
  (define second (refresh store first-refresh))
  (check-pred f:token-success? second)
  (check-equal? (f:token-success-scope second) "openid email offline_access")
  ;; A refresh response carries no ID token: the RP already has one, and a
  ;; second assertion would need the original nonce to be meaningful.
  (check-false (f:token-success-id-token second))
  (define second-refresh (f:token-success-refresh-token second))
  (check-true (string? second-refresh))
  (check-not-equal? second-refresh first-refresh)
  ;; The successor works and the predecessor is spent.
  (check-equal? (st:store-refresh-token-live-count store account-id 2000010) 1)
  (define third (refresh store second-refresh #:now 2000020))
  (check-pred f:token-success? third)
  ;; The access token minted by a rotation is a real bearer.
  (define claims (f:userinfo store (f:token-success-access-token second)
                             #:now 2000015))
  (check-equal? (hash-ref claims 'sub) (number->string account-id))
  ;; One rotation leaves exactly one live credential.
  (define live (st:store-refresh-token-live-count store account-id 2000010))
  (check-equal? live 1))

;; --- reuse detection --------------------------------------------------

(let*-values ([(store account-id) (make-world)]
              [(first) (exchange-code store (code-for store "openid email offline_access"))])
  (define first-refresh (f:token-success-refresh-token first))
  (define second (refresh store first-refresh))
  (define second-refresh (f:token-success-refresh-token second))
  ;; Replaying the spent ancestor is theft, not a retry.
  (define replay (refresh store first-refresh #:now 2000020))
  (check-pred f:oauth-failure? replay)
  (check-equal? (f:oauth-failure-error replay) "invalid_grant")
  ;; The burn reaches the whole family: the honest successor dies too.
  (check-equal? (st:store-refresh-token-live-count store account-id 2000010) 0)
  (define after (refresh store second-refresh #:now 2000030))
  (check-pred f:oauth-failure? after)
  (check-equal? (f:oauth-failure-error after) "invalid_grant")
  ;; The replayed ancestor cannot be resurrected either.
  (check-equal? (f:oauth-failure-error (refresh store first-refresh #:now 2000040))
                "invalid_grant"))

;; --- scope handling ---------------------------------------------------

(let*-values ([(store _) (make-world)]
              [(issued) (exchange-code store (code-for store "openid email offline_access"))])
  (define refresh-token (f:token-success-refresh-token issued))
  ;; Narrowing is allowed and echoed.
  (define narrowed (refresh store refresh-token #:scope "openid"))
  (check-pred f:token-success? narrowed)
  (check-equal? (f:token-success-scope narrowed) "openid")
  ;; Widening is refused and does not spend the token.
  (define widened (refresh store (f:token-success-refresh-token narrowed)
                            #:scope "openid email offline_access admin"))
  (check-pred f:oauth-failure? widened)
  (check-equal? (f:oauth-failure-error widened) "invalid_scope")
  (check-pred f:token-success?
              (refresh store (f:token-success-refresh-token narrowed)
                       #:scope "openid" #:now 2000030)))

;; --- client binding ---------------------------------------------------

(let*-values ([(store _) (make-world #:secret "s3cret-32-bytes-aaaaaaaaaaaaaa")]
              [(issued) (exchange-code store
                                       (code-for store "openid email offline_access")
                                       #:secret "s3cret-32-bytes-aaaaaaaaaaaaaa")])
  (define refresh-token (f:token-success-refresh-token issued))
  ;; Confidential client without its secret cannot use the grant.
  (check-equal? (f:oauth-failure-status (refresh store refresh-token))
                401)
  (check-equal? (f:oauth-failure-error (refresh store refresh-token))
                "invalid_client")
  ;; With the secret it can.
  (check-pred f:token-success?
              (refresh store refresh-token
                       #:secret "s3cret-32-bytes-aaaaaaaaaaaaaa")))

;; Another registered client cannot redeem it even with its own credentials.
(let*-values ([(store _) (make-world)]
              [(issued) (exchange-code store (code-for store "openid email offline_access"))])
  (st:store-client-add! store "other" (list "https://other.example.com/cb"))
  (define stolen (refresh store (f:token-success-refresh-token issued)
                          #:client "other"))
  (check-pred f:oauth-failure? stolen)
  (check-equal? (f:oauth-failure-error stolen) "invalid_grant"))

;; --- expiry and account state ----------------------------------------

(let*-values ([(store account-id) (make-world)]
              [(issued) (exchange-code store (code-for store "openid email offline_access"))])
  (define refresh-token (f:token-success-refresh-token issued))
  ;; Thirty days later the credential is past its window; that is an
  ;; ordinary timeout, so the family is left alone.
  (define late-now (+ 2000000 f:refresh-token-ttl-seconds 1))
  (define late (refresh store refresh-token #:now late-now))
  (check-equal? (f:oauth-failure-error late) "invalid_grant")
  ;; Expiry is a timeout, not theft: nothing is revoked, the row is simply
  ;; past its window and counts as dead at that instant.
  (check-equal? (st:store-refresh-token-live-count store account-id late-now) 0)
  (check-false (st:refresh-token-revoked?
                (st:store-refresh-token-lookup store
                                               (cd:sha256-hex refresh-token)
                                               late-now))))

(let*-values ([(store account-id) (make-world)]
              [(issued) (exchange-code store (code-for store "openid email offline_access"))])
  (define refresh-token (f:token-success-refresh-token issued))
  (st:store-account-set-disabled! store account-id #t)
  (define refused (refresh store refresh-token))
  (check-equal? (f:oauth-failure-error refused) "invalid_grant")
  ;; A disabled account's grants are burnt, not parked.
  (check-equal? (st:store-refresh-token-live-count store account-id 2000010) 0))

;; "Sign out everywhere" has to reach refresh tokens, otherwise the next
;; refresh walks straight back in.
(let*-values ([(store account-id) (make-world)]
              [(issued) (exchange-code store (code-for store "openid email offline_access"))])
  (define refresh-token (f:token-success-refresh-token issued))
  (check-equal? (f:revoke-account-sessions! store account-id
                                            #:reason "test-sign-out")
                2) ; one access token + one refresh token
  (check-equal? (f:oauth-failure-error (refresh store refresh-token))
                "invalid_grant")
  (check-false (f:userinfo store (f:token-success-access-token issued)
                           #:now 2000010)))

;; --- store primitives -------------------------------------------------

(let-values ([(store _) (make-world)])
  (st:store-refresh-token-add! store "hash-1" "fam-1" 1 "app" "openid" 3000000)
  (define row (st:store-refresh-token-lookup store "hash-1" 2000000))
  (check-pred st:refresh-token? row)
  (check-equal? (st:refresh-token-family-id row) "fam-1")
  (check-false (st:refresh-token-revoked? row))
  (check-true (st:store-refresh-token-consume! store "hash-1" 2000001))
  ;; Only one caller can spend a live token.
  (check-false (st:store-refresh-token-consume! store "hash-1" 2000002))
  (check-true (st:refresh-token-revoked? (st:store-refresh-token-lookup
                                          store "hash-1" 2000003)))
  (check-false (st:store-refresh-token-lookup store "hash-2" 2000000)))

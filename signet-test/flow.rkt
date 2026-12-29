#lang racket/base

;; The authorization-code flow end to end: authorize validation (the
;; RFC 6749 4.1.2.1 redirect-trust ladder), the signed login-request
;; round trip, login by password and by one-time code, PKCE redemption
;; (the RFC 7636 appendix B vector), replay refusal, client
;; authentication, and userinfo. The crown test is the family
;; contract: an ID token issued by this flow validates through
;; oidc-client's own validator with the nonce bound.

(require rackunit racket/file racket/string racket/list json
         (only-in web-server/http response-code)
         (prefix-in f: "../signet/flow.rkt")
         (prefix-in st: "../signet/store.rkt")
         (prefix-in pw: "../signet/password.rkt")
         (prefix-in tok: "../signet/tokens.rkt")
         (prefix-in cd: "../signet/codes.rkt")
         (prefix-in m: "../signet/mail.rkt")
         (prefix-in h: "../signet/http.rkt")
         (prefix-in jose: jose)
         (only-in oidc-client/discovery
                  parse-provider-metadata provider-metadata-jwks-uri)
         (only-in oidc-client/jwks fetch-jwks jwks-select-key)
         (only-in oidc-client/id-token validate-id-token))

(define issuer "https://id.example.com")
(define redirect-uri "https://app.example.com/cb")

;; RFC 7636 appendix B: verifier and its S256 challenge.
(define verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(define challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

(define base-params
  `(("client_id" . "app")
    ("redirect_uri" . ,redirect-uri)
    ("response_type" . "code")
    ("scope" . "openid email")
    ("state" . "st-123")
    ("nonce" . "n-42")
    ("code_challenge" . ,challenge)
    ("code_challenge_method" . "S256")))

(define (remove-param params key)
  (filter (lambda (p) (not (string=? (car p) key))) params))

(define (replace-param params key value)
  (for/list ([p (in-list params)])
    (if (string=? (car p) key) (cons key value) p)))

;; Fresh throwaway database under /tmp (the store-test precedent:
;; sqlite journal files are path-based, so the file must stay put
;; while the connection lives; the name is unique per call).
(define store-counter 0)
(define (fresh-store!)
  (set! store-counter (add1 store-counter))
  (st:open-store!
   (format "/tmp/signet-flow-test-~a-~a.db"
           (current-inexact-milliseconds) store-counter)))

;; A world with one registered client and one account; the account is
;; code-only unless a password is wanted. Low PBKDF2 iterations keep
;; the suite fast (parameter coverage lives in password.rkt's tests).
(define (make-world #:secret [secret #f] #:password? [password? #t])
  (define store (fresh-store!))
  (st:store-client-add! store "app" (list redirect-uri) #:secret secret)
  (define account-id
    (st:store-account-add!
     store "user@example.com"
     (and password?
          (pw:password-hash-encode
           (pw:hash-password "correct horse" #:iterations 1000)))))
  (values store account-id))

(define fake-sender
  (m:make-mail-sender "smtp.example.com" 465 "key" "secret" #:hostname "id.example.com"))

(define ring (tok:make-keyring (list (tok:make-signet-key))))

(define (password-login store [password "correct horse"]
                        #:now [now (current-seconds)])
  (f:login! store ring "user@example.com" password #f
            (f:authorize-request-validate store base-params)
            #:now now))

;; --- authorize-request validation -------------------------------------

(let-values ([(store account-id) (make-world)])
  (define ar (f:authorize-request-validate store base-params))
  (check-pred f:auth-request? ar)
  (check-equal? (f:auth-request-client-id ar) "app")
  (check-equal? (f:auth-request-scope ar) "openid email")
  (check-equal? (f:auth-request-nonce ar) "n-42")
  (check-equal? (f:auth-request-state ar) "st-123")
  (check-equal? (f:auth-request-method ar) "S256")

  ;; Unknown client: rendered error, never a redirect.
  (define bad-client
    (f:authorize-request-validate
     store (replace-param base-params "client_id" "attacker")))
  (check-pred f:authorize-failure? bad-client)
  (check-equal? (f:authorize-failure-error bad-client) "invalid_request")
  (check-false (f:authorize-failure-redirect-uri bad-client))

  ;; Missing client_id altogether: same rendered-error shape.
  (check-false
   (f:authorize-failure-redirect-uri
    (f:authorize-request-validate
     store (remove-param base-params "client_id"))))

  ;; Unregistered redirect_uri: no trusted destination exists.
  (define bad-redirect
    (f:authorize-request-validate
     store (replace-param base-params "redirect_uri"
                          "https://evil.example.com/cb")))
  (check-pred f:authorize-failure? bad-redirect)
  (check-false (f:authorize-failure-redirect-uri bad-redirect))

  ;; Once the redirect is validated, later failures redirect back
  ;; with the state echoed (RFC 6749 4.1.2.1).
  (define bad-scope
    (f:authorize-request-validate
     store (replace-param base-params "scope" "email")))
  (check-equal? (f:authorize-failure-error bad-scope) "invalid_scope")
  (check-equal? (f:authorize-failure-redirect-uri bad-scope) redirect-uri)
  (check-equal? (f:authorize-failure-state bad-scope) "st-123")

  (check-equal?
   (f:authorize-failure-error
    (f:authorize-request-validate
     store (replace-param base-params "response_type" "token")))
   "unsupported_response_type")

  ;; Public clients must send a challenge...
  (check-equal?
   (f:authorize-failure-error
    (f:authorize-request-validate
     store (remove-param base-params "code_challenge")))
   "invalid_request")
  ;; ...and plain is never accepted (RFC 7636's default is plain).
  (check-equal?
   (f:authorize-failure-error
    (f:authorize-request-validate
     store (replace-param base-params "code_challenge_method" "plain")))
   "invalid_request")
  (check-equal?
   (f:authorize-failure-error
    (f:authorize-request-validate
     store (remove-param base-params "code_challenge_method")))
   "invalid_request")
  ;; A malformed challenge is refused.
  (check-equal?
   (f:authorize-failure-error
    (f:authorize-request-validate
     store (replace-param base-params "code_challenge" "too-short")))
   "invalid_request"))

;; Confidential clients may skip PKCE entirely.
(let-values ([(cstore _)
              (make-world #:secret "s3cret-32-bytes-aaaaaaaaaaaaaa")])
  (check-pred f:auth-request?
              (f:authorize-request-validate
               cstore (remove-param base-params "code_challenge"))))

;; --- signed request round trip ----------------------------------------

(let-values ([(store account-id) (make-world)])
  (define ar (f:authorize-request-validate store base-params))
  (define request (f:encode-auth-request ring ar))
  (check-pred string? request)
  (check-equal? (f:decode-auth-request ring request) ar)
  ;; Tampering with any character breaks the signature.
  (define tampered
    (string-append (substring request 0 5)
                   (if (string=? (substring request 5 6) "A") "B" "A")
                   (substring request 6)))
  (check-false (f:decode-auth-request ring tampered))
  ;; Garbage is garbage.
  (check-false (f:decode-auth-request ring "not.a.jws"))
  ;; A different ring did not sign it.
  (check-false (f:decode-auth-request
                (tok:make-keyring (list (tok:make-signet-key)))
                request)))

;; --- login: password --------------------------------------------------

(let-values ([(store account-id) (make-world)])
  (define result (password-login store #:now 2000000))
  (check-pred f:code-redirect? result)
  (check-equal? (f:code-redirect-uri result) redirect-uri)
  (check-equal? (f:code-redirect-state result) "st-123")
  (define code (f:code-redirect-code result))
  (check-true (and (string? code)
                   (regexp-match? #px"^[A-Za-z0-9_-]{43}$" code)))

  ;; Wrong password and unknown email share one failure shape.
  (check-equal? (f:login-retry-reason (password-login store "wrong horse"))
                'bad-credentials)
  (check-equal?
   (f:login-retry-reason
    (f:login! store ring "ghost@example.com" "whatever" #f
              (f:authorize-request-validate store base-params)))
   'bad-credentials)
  ;; Neither password nor code: its own reason.
  (check-equal?
   (f:login-retry-reason
    (f:login! store ring "user@example.com" #f #f
              (f:authorize-request-validate store base-params)))
   'no-credentials)

  ;; The throttle is per email address (the ghost-email probe above
  ;; spends its own key): this key has wrong password + empty form =
  ;; two spent, so three more wrong passwords exhaust the five, and
  ;; the right password is then refused too.
  (check-equal? (f:login-retry-reason
                 (password-login store "wrong horse" #:now 2000010))
                'bad-credentials)
  (check-equal? (f:login-retry-reason
                 (password-login store "wrong horse" #:now 2000011))
                'bad-credentials)
  (check-equal? (f:login-retry-reason
                 (password-login store "wrong horse" #:now 2000012))
                'bad-credentials)
  (check-equal? (f:login-retry-reason (password-login store #:now 2000013))
                'throttled)

  ;; Disabled accounts answer like bad credentials.
  (st:store-account-set-disabled! store account-id #t)
  (st:store-throttle-reset! store "login:user@example.com")
  (check-equal? (f:login-retry-reason (password-login store #:now 2000012))
                'bad-credentials))

;; --- login: one-time code ---------------------------------------------

(let-values ([(store account-id) (make-world #:password? #f)])
  (define captured #f)
  (define-values (code sends)
    (cd:issue-code! store account-id "login"
                    (lambda (c) (set! captured c))
                    #:now 1000000))
  (check-true (and code (regexp-match? #px"^[1-9][0-9]{5}$" code)))
  (check-equal? captured code)
  (define result
    (f:login! store ring "user@example.com" #f code
              (f:authorize-request-validate store base-params)
              #:now 1000001))
  (check-pred f:code-redirect? result)
  ;; Mailbox possession verified the address.
  (check-true (st:account-email-verified?
               (st:store-account-by-id store account-id)))
  ;; The code is single-use.
  (st:store-throttle-reset! store "login:user@example.com")
  (check-equal?
   (f:login-retry-reason
    (f:login! store ring "user@example.com" #f code
              (f:authorize-request-validate store base-params)
              #:now 1000002))
   'bad-credentials))

;; request-login-code: real mail only for existing accounts, 'ok for
;; every address (no enumeration).
(let*-values ([(store account-id) (make-world #:password? #f)])
  (define sent 0)
  (f:request-login-code!
   store fake-sender "user@example.com"
   #:now 1000000
   #:send (lambda args (set! sent (add1 sent))))
  (check-equal? sent 1))
(let*-values ([(store _) (make-world)])
  (define sent 0)
  (f:request-login-code!
   store fake-sender "ghost@example.com"
   #:now 1000000
   #:send (lambda args (set! sent (add1 sent))))
  (check-equal? sent 0))

;; --- token exchange ---------------------------------------------------

(define (exchange store code vrfr #:now [now 2000000])
  (f:token-exchange! store ring issuer "app" #f
                     `(("grant_type" . "authorization_code")
                       ("code" . ,code)
                       ("redirect_uri" . ,redirect-uri)
                       ("code_verifier" . ,vrfr))
                     #:now now))

(let*-values ([(store account-id) (make-world)]
              [(result) (password-login store #:now 2000000)])
  (define code (f:code-redirect-code result))

  ;; Happy path: the appendix-B verifier redeems its challenge.
  (define ok (exchange store code verifier))
  (check-pred f:token-success? ok)
  (define id-token (f:token-success-id-token ok))
  (define access-token (f:token-success-access-token ok))
  (check-equal? (f:token-success-expires-in ok) 3600)

  ;; Replay: the code is spent.
  (define replay (exchange store code verifier))
  (check-pred f:oauth-failure? replay)
  (check-equal? (f:oauth-failure-error replay) "invalid_grant")

  ;; Wrong verifier fails (and burns its fresh code).
  (define r2 (password-login store #:now 2000020))
  (check-equal?
   (f:oauth-failure-error
    (exchange store (f:code-redirect-code r2)
              (string-append verifier "x")))
   "invalid_grant")

  ;; Wrong redirect_uri fails the same way.
  (define r3 (password-login store #:now 2000030))
  (check-equal?
   (f:oauth-failure-error
    (f:token-exchange! store ring issuer "app" #f
                       `(("grant_type" . "authorization_code")
                         ("code" . ,(f:code-redirect-code r3))
                         ("redirect_uri" . "https://app.example.com/other")
                         ("code_verifier" . ,verifier))
                       #:now 2000031))
   "invalid_grant")

  ;; Unknown code.
  (check-equal? (f:oauth-failure-error (exchange store "AAAA" verifier))
                "invalid_grant")

  ;; Unsupported grant type.
  (check-equal?
   (f:oauth-failure-error
    (f:token-exchange! store ring issuer "app" #f
                       `(("grant_type" . "password")
                         ("code" . "x")
                         ("redirect_uri" . ,redirect-uri))))
   "unsupported_grant_type")

  ;; Malformed verifier (charset) never reaches the store.
  (define r4 (password-login store #:now 2000040))
  (check-equal?
   (f:oauth-failure-error
    (exchange store (f:code-redirect-code r4) "short" #:now 2000041))
   "invalid_request")

  ;; --- the family contract: oidc-client validates our ID token ----
  (define metadata
    (parse-provider-metadata (h:discovery-document issuer) issuer))
  (define jwks-bytes
    (string->bytes/utf-8 (jsexpr->string (h:jwks-document ring))))
  (define keys
    (fetch-jwks (provider-metadata-jwks-uri metadata)
                #:get (lambda (uri)
                        (values 200 '("Content-Type: application/json")
                                jwks-bytes))))
  (define key (jwks-select-key keys (jose:jwk-kid (first keys))))
  (define claims
    (validate-id-token id-token issuer "app" key #:nonce "n-42"
                       #:now 2000050))
  (check-equal? (hash-ref claims 'sub) (number->string account-id))
  (check-equal? (hash-ref claims 'email) "user@example.com")
  ;; A password-created account carries an unverified address; only
  ;; the one-time-code path proves the mailbox.
  (check-equal? (hash-ref claims 'email_verified) #f)
  (check-equal? (hash-ref claims 'azp) "app")
  (check-equal? (hash-ref claims 'auth_time) 2000000)

  ;; Wrong nonce is rejected on the RP side.
  (check-exn exn:fail?
            (lambda ()
              (validate-id-token id-token issuer "app" key #:nonce "other"
                                 #:now 2000050)))

  ;; --- userinfo -------------------------------------------------------
  (define info (f:userinfo store access-token #:now 2000060))
  (check-equal? (hash-ref info 'sub) (number->string account-id))
  (check-equal? (hash-ref info 'email) "user@example.com")
  (check-false (f:userinfo store access-token #:now 2004000)) ; expired
  (check-false (f:userinfo store "garbage" #:now 2000060))    ; unknown

  ;; --- http documents and responses -----------------------------------
  (define doc (h:token-success-document access-token "Bearer" 3600 id-token))
  (check-equal? (hash-ref doc 'token_type) "Bearer")
  (check-equal? (hash-ref doc 'id_token) id-token)
  (check-equal? (hash-ref doc 'expires_in) 3600)
  (check-equal? (response-code
                 (h:token-success-response access-token "Bearer" 3600
                                           id-token))
               200)
  (check-equal? (response-code (h:bearer-unauthorized-response "expired"))
               401)
  (check-equal? (response-code (h:redirect-response redirect-uri)) 302)
  (check-equal? (response-code
                 (h:oauth-error-response "invalid_client" "x"
                                         #:status 401))
               401)
  (check-equal? (response-code (h:oauth-error-response "invalid_grant" "x"))
               400)

  ;; append-query: existing query and percent-encoding both behave.
  (check-equal? (h:append-query redirect-uri `((code . "abc") (state . "x y")))
                (string-append redirect-uri "?code=abc&state=x%20y"))
  (check-equal? (h:append-query "https://a/b?z=1" `((code . "c")))
                "https://a/b?z=1&code=c")

  ;; The login form carries the signed request, both intents, and
  ;; fixed-vocabulary error text.
  (define html (h:login-form-html "/authorize" "jws.token"
                                  #:error 'bad-credentials))
  (check-true (string-contains? html "name=\"request\" value=\"jws.token\""))
  (check-true (string-contains? html "邮箱、密码或验证码不正确"))
  (check-true (string-contains? html "name=\"intent\" value=\"send\""))
  (check-false (string-contains?
                (h:login-form-html "/authorize" "jws.token")
                "class=\"error\""))
  (check-equal? (response-code (h:login-form-response "/authorize" "jws"))
               200)

  ;; The authorize error page renders the vocabulary, not a redirect.
  (check-equal?
   (response-code
    (h:authorize-error-page
     (f:authorize-request-validate
      store (replace-param base-params "scope" "email"))))
   400))

;; --- confidential client authentication -------------------------------

(let*-values ([(store account-id)
                (make-world #:secret "s3cret-32-bytes-aaaaaaaaaaaaaa")]
              [(no-pkce)
                (remove-param base-params "code_challenge")]
              [(result)
                (f:login! store ring "user@example.com" "correct horse" #f
                          (f:authorize-request-validate store no-pkce)
                          #:now 2000000)])
  (check-pred f:code-redirect? result)
  (define code (f:code-redirect-code result))
  ;; Missing secret: 401 invalid_client.
  (define no-secret
    (f:token-exchange! store ring issuer "app" #f
                       `(("grant_type" . "authorization_code")
                         ("code" . ,code)
                         ("redirect_uri" . ,redirect-uri))
                       #:now 2000000))
  (check-pred f:oauth-failure? no-secret)
  (check-equal? (f:oauth-failure-status no-secret) 401)
  (check-equal? (f:oauth-failure-error no-secret) "invalid_client")
  ;; The failed client auth did not spend the code.
  (define ok
    (f:token-exchange! store ring issuer "app"
                       "s3cret-32-bytes-aaaaaaaaaaaaaa"
                       `(("grant_type" . "authorization_code")
                         ("code" . ,code)
                         ("redirect_uri" . ,redirect-uri))
                       #:now 2000000))
  (check-pred f:token-success? ok)
  ;; Wrong secret on a fresh code.
  (define r2
    (f:login! store ring "user@example.com" "correct horse" #f
              (f:authorize-request-validate store no-pkce)
              #:now 2000010))
  (define wrong-secret
    (f:token-exchange! store ring issuer "app" "nope"
                       `(("grant_type" . "authorization_code")
                         ("code" . ,(f:code-redirect-code r2))
                         ("redirect_uri" . ,redirect-uri))
                       #:now 2000010))
  (check-equal? (f:oauth-failure-error wrong-secret) "invalid_client")
  ;; Unknown client.
  (check-equal?
   (f:oauth-failure-error
    (f:token-exchange! store ring issuer "ghost" "x"
                       `(("grant_type" . "authorization_code")
                         ("code" . "junk")
                         ("redirect_uri" . ,redirect-uri))
                       #:now 2000011))
   "invalid_client"))

;; --- code expiry --------------------------------------------------------

(let*-values ([(store account-id) (make-world)]
              [(result) (password-login store #:now 2000000)])
  ;; 301 seconds later the code is dead (TTL 300).
  (check-equal?
   (f:oauth-failure-error
    (exchange store (f:code-redirect-code result) verifier #:now 2000301))
   "invalid_grant"))

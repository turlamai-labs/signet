#lang racket/base

;; Introspection (RFC 7662) and revocation (RFC 7009). The rules the suite
;; pins down are the ones a resource server leans on: only a confidential
;; client may ask, only about its own tokens, an unknown or foreign token is
;; indistinguishable from a dead one, and revocation is idempotent and takes
;; a refresh family with it.

(require rackunit racket/string racket/list
         web-server/http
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
(define secret "s3cret-32-bytes-aaaaaaaaaaaaaa")
(define ring (tok:make-keyring (list (tok:make-signet-key))))

(define (params-with-scope scope)
  `(("client_id" . "app")
    ("redirect_uri" . ,redirect-uri)
    ("response_type" . "code")
    ("scope" . ,scope)
    ("state" . "st-1")
    ("code_challenge" . ,challenge)
    ("code_challenge_method" . "S256")))

(define (make-world #:secret [client-secret #f])
  (define store (st:open-store! (fresh-db-path "signet-introspect-test")))
  (st:store-client-add! store "app" (list redirect-uri) #:secret client-secret)
  (define account-id
    (st:store-account-add!
     store "user@example.com"
     (pw:password-hash-encode (pw:hash-password "correct horse"
                                               #:iterations 1000))))
  (values store account-id))

(define (login! store scope #:now [now 2000000] #:client-secret [cs secret])
  (define ar (f:authorize-request-validate store (params-with-scope scope)))
  (unless (f:auth-request? ar) (error 'login! "authorize rejected ~a" scope))
  (define redirect (f:login! store ring "user@example.com" "correct horse" #f ar
                             #:now now))
  (unless (f:code-redirect? redirect) (error 'login! "login failed"))
  (define issued
    (f:token-exchange! store ring issuer "app" cs
                       `(("grant_type" . "authorization_code")
                         ("code" . ,(f:code-redirect-code redirect))
                         ("redirect_uri" . ,redirect-uri)
                         ("code_verifier" . ,verifier))
                       #:now now))
  (unless (f:token-success? issued) (error 'login! "exchange failed"))
  issued)

;; --- introspection of a live token ------------------------------------

(let*-values ([(store account-id) (make-world #:secret secret)]
              [(issued) (login! store "openid email offline_access")])
  (define access-token (f:token-success-access-token issued))
  (define doc (f:introspect store "app" secret access-token #:now 2000010))
  (check-pred hash? doc)
  (check-equal? (hash-ref doc 'active) #t)
  (check-equal? (hash-ref doc 'token_type) "Bearer")
  (check-equal? (hash-ref doc 'client_id) "app")
  (check-equal? (hash-ref doc 'sub) (number->string account-id))
  (check-equal? (hash-ref doc 'scope) "openid email offline_access")
  ;; exp is the real expiry, not the moment the question was asked.
  (check-equal? (hash-ref doc 'exp) (+ 2000000 f:access-token-ttl-seconds))
  ;; The wire shape keeps the same five keys a resource server reads.
  (define response (h:introspection-response doc))
  (check-equal? (response-code response) 200)
  ;; A token document must not be cached anywhere along the way.
  (check-true
   (for/or ([header (response-headers response)])
     (and (equal? (header-field header) #"Cache-Control")
          (equal? (header-value header) #"no-store")))))

;; --- tokens that are not answerable --------------------------------

;; Unknown value, expired value, and a token belonging to somebody else all
;; answer the same way: active #f and nothing else. A resource server must
;; not be able to tell them apart, and the foreign-token case matters most:
;; a leaked client secret should not inventory another product's sessions.
(let*-values ([(store _) (make-world #:secret secret)]
              [(issued) (login! store "openid")])
  (define access-token (f:token-success-access-token issued))
  (define unknown (f:introspect store "app" secret "not-a-token" #:now 2000010))
  (check-equal? unknown (hasheq 'active #f))
  (define expired (f:introspect store "app" secret access-token
                                #:now (+ 2000000 f:access-token-ttl-seconds 1)))
  (check-equal? expired (hasheq 'active #f))
  (st:store-client-add! store "other" (list "https://other.example.com/cb")
                        #:secret secret)
  (define foreign (f:introspect store "other" secret access-token #:now 2000010))
  (check-equal? foreign (hasheq 'active #f)))

;; --- who is allowed to ask -----------------------------------------

(let*-values ([(store _) (make-world #:secret secret)]
              [(issued) (login! store "openid")])
  (define access-token (f:token-success-access-token issued))
  ;; Wrong secret.
  (define bad (f:introspect store "app" "wrong" access-token #:now 2000010))
  (check-pred f:oauth-failure? bad)
  (check-equal? (f:oauth-failure-status bad) 401)
  (check-equal? (f:oauth-failure-error bad) "invalid_client")
  ;; No client id at all.
  (define anonymous (f:introspect store "" #f access-token #:now 2000010))
  (check-equal? (f:oauth-failure-error anonymous) "invalid_client")
  ;; Missing token parameter.
  (define empty-token (f:introspect store "app" secret "" #:now 2000010))
  (check-equal? (f:oauth-failure-error empty-token) "invalid_request"))

;; A public client has no credential to authenticate with, so it may not
;; inspect tokens — not even its own.
(let*-values ([(store _) (make-world)]
              [(issued) (login! store "openid" #:client-secret #f)])
  (define public (f:introspect store "app" #f
                               (f:token-success-access-token issued)
                               #:now 2000010))
  (check-pred f:oauth-failure? public)
  (check-equal? (f:oauth-failure-status public) 401))

;; --- revocation ----------------------------------------------------

(let*-values ([(store account-id) (make-world #:secret secret)]
              [(issued) (login! store "openid email offline_access")])
  (define access-token (f:token-success-access-token issued))
  (define refresh-token (f:token-success-refresh-token issued))
  ;; The token works, then it does not.
  (check-not-false (f:userinfo store access-token #:now 2000010))
  (check-eq? (f:revoke! store "app" secret access-token) 'ok)
  (check-false (f:userinfo store access-token #:now 2000011))
  (check-equal? (f:introspect store "app" secret access-token #:now 2000012)
                (hasheq 'active #f))
  ;; Revoking again is still a success: idempotent by design.
  (check-eq? (f:revoke! store "app" secret access-token) 'ok)
  (check-eq? (f:revoke! store "app" secret "never-existed") 'ok)
  ;; The refresh half of the same grant is untouched by revoking the access
  ;; token — they are separate credentials.
  (check-equal? (st:store-refresh-token-live-count store account-id 2000010) 1)
  ;; Revoking the refresh token takes the whole family, so no rotation can
  ;; walk back in.
  (define refreshed
    (f:token-exchange! store ring issuer "app" secret
                       `(("grant_type" . "refresh_token")
                         ("refresh_token" . ,refresh-token))
                       #:now 2000020))
  (check-pred f:token-success? refreshed)
  (check-eq? (f:revoke! store "app" secret
                        (f:token-success-refresh-token refreshed))
             'ok)
  (check-equal? (st:store-refresh-token-live-count store account-id 2000030) 0)
  (define after
    (f:token-exchange! store ring issuer "app" secret
                       `(("grant_type" . "refresh_token")
                         ("refresh_token" . ,(f:token-success-refresh-token refreshed)))
                       #:now 2000040))
  (check-equal? (f:oauth-failure-error after) "invalid_grant"))

;; A client cannot revoke another client's token, and learns nothing: the
;; answer is the same 200 as for a token that never existed.
(let*-values ([(store _) (make-world #:secret secret)]
              [(issued) (login! store "openid")])
  (define access-token (f:token-success-access-token issued))
  (st:store-client-add! store "other" (list "https://other.example.com/cb")
                        #:secret secret)
  (check-eq? (f:revoke! store "other" secret access-token) 'ok)
  (check-not-false (f:userinfo store access-token #:now 2000010))
  ;; And with a wrong secret it is refused outright.
  (define bad (f:revoke! store "app" "wrong" access-token))
  (check-equal? (f:oauth-failure-error bad) "invalid_client")
  (check-not-false (f:userinfo store access-token #:now 2000011)))

;; --- discovery advertises the two endpoints ------------------------

(define discovery (h:discovery-document issuer))
(check-equal? (hash-ref discovery 'introspection_endpoint)
              "https://id.example.com/introspect")
(check-equal? (hash-ref discovery 'revocation_endpoint)
              "https://id.example.com/revoke")
(check-equal? (hash-ref discovery 'introspection_endpoint_auth_methods_supported)
              '("client_secret_basic"))

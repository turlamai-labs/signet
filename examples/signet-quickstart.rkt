#lang racket/base

;; Committed quickstart: one full authorization-code round trip
;; through the public API — no network, no real secrets. CI runs this
;; after the test suite (jose/oidc-client precedent).

(require racket/file
         (prefix-in s: signet)
         (prefix-in jose: jose))

;; RFC 7636 appendix B pair, so the demo exercises a real vector.
(define verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(define challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

;; A throwaway database under the system temporary directory (sqlite
;; journals are path-based; the file stays while the connection lives
;; and is removed at the end).
(define db (path->string (make-temporary-file "signet-quickstart-~a.db")))
(define store (s:open-store! db))

(s:store-client-add! store "demo-app"
                     '("https://app.example.com/cb")
                     #:secret "demo-secret-not-real")
(define account-id
  (s:store-account-add!
   store "user@example.com"
   ;; Low iterations keep the demo quick; production defaults are the
   ;; library's (password.rkt documents the OWASP guidance).
   (s:password-hash-encode
    (s:hash-password "correct horse battery" #:iterations 1000))))

(define ring (s:make-keyring (list (s:make-signet-key))))
(define issuer "https://id.example.com")

;; 1. The RP hands us an authorize request; we validate it.
(define ar
  (s:authorize-request-validate
   store
   `(("client_id" . "demo-app")
     ("redirect_uri" . "https://app.example.com/cb")
     ("response_type" . "code")
     ("scope" . "openid email")
     ("state" . "xyz")
     ("nonce" . "n0nce")
     ("code_challenge" . ,challenge)
     ("code_challenge_method" . "S256"))))
(unless (s:auth-request? ar) (error 'quickstart "authorize rejected"))

;; 2. The login form round-trips the request as a signed token.
(define request (s:encode-auth-request ring ar))
(unless (equal? ar (s:decode-auth-request ring request))
  (error 'quickstart "request round trip failed"))

;; 3. The user signs in with a password; we mint a one-time code.
(define redirect
  (s:login! store ring "user@example.com" "correct horse battery" #f ar))
(unless (s:code-redirect? redirect) (error 'quickstart "login failed"))
(define code (s:code-redirect-code redirect))
(printf "authorization code: ~a...~n" (substring code 0 8))

;; 4. The RP redeems code + verifier (and its client secret) for tokens.
(define issued
  (s:token-exchange!
   store ring issuer "demo-app" "demo-secret-not-real"
   `(("grant_type" . "authorization_code")
     ("code" . ,code)
     ("redirect_uri" . "https://app.example.com/cb")
     ("code_verifier" . ,verifier))))
(unless (s:token-success? issued) (error 'quickstart "exchange failed"))
(printf "id-token: ~a...~n"
        (substring (s:token-success-id-token issued) 0 24))

;; 5. The access token answers userinfo.
(define claims (s:userinfo store (s:token-success-access-token issued)))
(unless (and (hash? claims)
             (string=? (hash-ref claims 'sub)
                       (number->string account-id)))
  (error 'quickstart "userinfo failed"))
(printf "userinfo: sub=~a email=~a~n"
        (hash-ref claims 'sub) (hash-ref claims 'email))

;; 6. The code is single-use: replay is refused.
(define replayed
  (s:token-exchange!
   store ring issuer "demo-app" "demo-secret-not-real"
   `(("grant_type" . "authorization_code")
     ("code" . ,code)
     ("redirect_uri" . "https://app.example.com/cb")
     ("code_verifier" . ,verifier))))
(unless (s:oauth-failure? replayed) (error 'quickstart "replay accepted"))
(with-handlers ([exn:fail? (lambda (e) (void))])
  (delete-file db))
(displayln "signet quickstart: OK")

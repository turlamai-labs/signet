#lang racket/base

;; RP-side staging verification: validate a signet ID token exactly
;; the way a relying party does, through oidc-client (the family RP
;; library). Usage:
;;   racket verify-id-token.rkt <issuer> <client-id> <nonce> <id-token>
;; Metadata and JWKS are fetched through curl -k (the staging front
;; uses Caddy's internal CA).

(require json racket/string racket/system
         (prefix-in jose: jose)
         (prefix-in oc: oidc-client/discovery)
         (prefix-in oc: oidc-client/jwks)
         (prefix-in oc: oidc-client/id-token))

(define (curl uri)
  (define o (open-output-bytes))
  (parameterize ([current-output-port o])
    (unless (system (format "curl -sfk ~a" uri))
      (raise-user-error 'verify "curl failed for ~a" uri))
    (get-output-bytes o)))

;; main only: `raco test` walks this file but must not run the CLI.
(module+ main
  (define argv (current-command-line-arguments))
  (define issuer (vector-ref argv 0))
  (define client-id (vector-ref argv 1))
  (define nonce (vector-ref argv 2))
  (define token (vector-ref argv 3))

  (define metadata
    (oc:parse-provider-metadata
     (string->jsexpr
      (bytes->string/utf-8
       (curl (string-append issuer "/.well-known/openid-configuration"))))
     issuer))
  (define jwks-bytes (curl (oc:provider-metadata-jwks-uri metadata)))
  (define keys
    (oc:fetch-jwks (oc:provider-metadata-jwks-uri metadata)
                   #:get (lambda (uri)
                           (values 200 '("Content-Type: application/json")
                                   jwks-bytes))))
  (define kid
    (hash-ref (jose:jws-header-jsexpr (jose:jws-parse token)) 'kid))
  (define key (oc:jwks-select-key keys kid))
  (define claims (oc:validate-id-token token issuer client-id key #:nonce nonce))
  (printf "ID TOKEN VALID~nsub=~a email=~a email_verified=~a azp=~a auth_time=~a~n"
          (hash-ref claims 'sub) (hash-ref claims 'email)
          (hash-ref claims 'email_verified) (hash-ref claims 'azp)
          (hash-ref claims 'auth_time)))

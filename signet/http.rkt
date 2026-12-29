#lang racket/base

;; The OIDC facade's HTTP surface. This module owns request/response
;; shaping only: discovery and JWKS are pure JSON over the keyring;
;; authorize and token delegate to the flow functions and never touch
;; the store or mailer directly. Error responses carry the OAuth 2.0
;; error vocabulary (RFC 6749 section 5.2); HTML is a single minimal
;; login form with no client-side code.

(require racket/contract racket/string json
         web-server/http
         (prefix-in jose: jose)
         (prefix-in tok: "tokens.rkt"))

(provide
 (contract-out
  [discovery-document (-> string? hash?)]
  [discovery-response (-> string? response?)]
  [jwks-document (-> tok:keyring? hash?)]
  [jwks-response (-> tok:keyring? response?)]
  [json-response (-> hash? response?)]
  [oauth-error-document
   (->* (string? string?) (#:description string?) hash?)]
  [oauth-error-response
   (->* (string? string?) (#:description string?) response?)]))

;; The discovery document (OIDC Discovery 1.0 section 3): every field
;; oidc-client validates plus the endpoints this facade serves.
(define (discovery-document issuer)
  (hasheq
   'issuer issuer
   'authorization_endpoint (string-append issuer "/authorize")
   'token_endpoint (string-append issuer "/token")
   'jwks_uri (string-append issuer "/jwks")
   'userinfo_endpoint (string-append issuer "/userinfo")
   'response_types_supported '("code")
   'subject_types_supported '("public")
   'id_token_signing_alg_values_supported '("EdDSA")
   'scopes_supported '("openid")
   'token_endpoint_auth_methods_supported '("client_secret_basic"
                                            "none")
   'code_challenge_methods_supported '("S256")))

(define (json-response document)
  (response/full
   200 #"OK" (current-seconds)
   #"application/json; charset=utf-8"
   '()
   (list (string->bytes/utf-8 (jsexpr->string document)))))

(define (discovery-response issuer)
  (json-response (discovery-document issuer)))

;; The JWKS is the keyring's public export; private members never
;; leave this module.
(define (jwks-document ring)
  (hasheq 'keys
           (for/list ([jwk (in-list (tok:keyring-jwks ring))])
             (hasheq 'kty "OKP"
                     'crv "Ed25519"
                     'x (jose:base64url-encode (jose:jwk-okp-x jwk))
                     'kid (or (jose:jwk-kid jwk) "")
                     'use "sig"))))

(define (jwks-response ring)
  (json-response (jwks-document ring)))

;; RFC 6749 section 5.2 shaped errors, JSON, never HTML.
(define (oauth-error-document error code #:description [description #f])
  (let ([base (hasheq 'error error 'error_description code)])
    (if description
        (hash-set base 'error_uri description)
        base)))

(define (oauth-error-response error code #:description [description #f])
  (response/full
   400 #"Bad Request" (current-seconds)
   #"application/json; charset=utf-8"
   '()
   (list
    (string->bytes/utf-8
     (jsexpr->string (oauth-error-document error code
                                           #:description description))))))

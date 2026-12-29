#lang racket/base

;; Token issuance: deterministic keys from seeds, derived kids, JWKS
;; export, and the full signet-issues / oidc-client-validates loop
;; (the interop contract the family depends on).

(require rackunit racket/list json
         (prefix-in s: "../signet/tokens.rkt")
         (prefix-in jose: jose)
         (prefix-in o: oidc-client/authorization)
         (only-in oidc-client/id-token validate-id-token)
         (only-in oidc-client/private/errors exn:fail:oidc?))

;; Deterministic derivation from a seed (RFC 8032 TEST 1 key).
(define seed
  (jose:base64url-decode
   "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"))
(define pub
  (jose:base64url-decode
   "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"))

(define k1 (s:make-signet-key #:seed seed))
(check-equal?
 (jose:base64url-encode (jose:ed25519-public-key-a (s:signet-key-public k1)))
 "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
;; Kid = first 96 bits of the public key, base64url.
(check-equal? (s:signet-key-kid k1) (jose:base64url-encode (subbytes pub 0 12)))
;; Determinism: same seed, same kid.
(check-equal? (s:signet-key-kid (s:make-signet-key #:seed seed))
              (s:signet-key-kid k1))
;; Explicit kids are honored.
(check-equal? (s:signet-key-kid (s:make-signet-key #:kid "named" #:seed seed))
              "named")
;; Random keys differ.
(check-not-equal? (s:signet-key-kid (s:make-signet-key)) (s:signet-key-kid (s:make-signet-key)))

;; Keyring: first key signs, whole set exports as JWKS.
(define (hex->bytes s)
  (define out (make-bytes (quotient (string-length s) 2)))
  (for ([i (in-range (bytes-length out))])
    (bytes-set! out i
                (string->number (substring s (* 2 i) (+ 2 (* 2 i))) 16)))
  out)

(define k2 (s:make-signet-key #:seed
              (hex->bytes
               "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")))
(define ring (s:make-keyring (list k1 k2)))
(check-equal? (s:keyring-signing-key ring) k1)
(s:keyring-add!
 ring (s:make-signet-key #:seed
        (hex->bytes
         "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")))
(check-equal? (length (s:keyring-keys ring)) 3)
(check-equal? (s:keyring-signing-key ring) (first (s:keyring-keys ring)))

;; JWKS export parses as jose JWKs with kids intact.
(define jwks (s:keyring-jwks ring))
(check-equal? (length jwks) 3)
(for ([jwk (in-list jwks)])
  (check-true (jose:jwk-okp? jwk))
  (check-true (string? (jose:jwk-kid jwk))))

;; --- the full loop -----------------------------------------------------

;; signet issues; oidc-client validates through its own flow layer
;; with the keyring's JWKS and the default (asymmetric) allow-list.
(define issuer "https://id.example.com")
(define client-id "client-1")
(define token
  (s:issue-id-token ring issuer "user-42" client-id
                    #:extra-claims (hasheq 'nonce "n-1" 'email "u@example.com")
                    #:now 1900000000 #:ttl 300))
(define claims
  (validate-id-token token issuer client-id (first jwks)
                     #:nonce "n-1" #:now 1900000000))
(check-equal? (hash-ref claims 'sub) "user-42")
(check-equal? (hash-ref claims 'email) "u@example.com")
;; exp lands at now+ttl.
(check-equal? (hash-ref claims 'exp) (+ 1900000000 300))
;; The header carries the signing key's kid.
(define parsed (jose:jws-parse token))
(check-equal? (hash-ref (jose:jws-header-jsexpr parsed) 'kid)
              (s:signet-key-kid (s:keyring-signing-key ring)))

;; A wrong nonce fails through oidc-client's rule.
(check-exn exn:fail:oidc?
 (lambda ()
   (validate-id-token token issuer client-id (first jwks)
                      #:nonce "other" #:now 1900000000)))
;; And a stale now (beyond ttl + default skew) fails expiry.
(check-exn exn:fail:oidc?
 (lambda ()
   (validate-id-token token issuer client-id (first jwks)
                      #:now (+ 1900000000 1000))))

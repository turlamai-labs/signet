#lang racket/base

;; ID-token issuance for signet: Ed25519 keypairs (seed from the OS
;; CSPRNG), a rotating key set where the newest key signs and older
;; keys keep verifying (the RFC 7517 section 4.1.4 overlap window),
;; and ID-token construction with the OIDC Core section 2 claim set.
;; Signing keys are values; persistence and rotation policy live in
;; the service layer, which decides when to retire a key.

(require racket/contract racket/list json racket/random)

(require (prefix-in jose: jose))

(provide
 (contract-out
  [signet-key? (-> any/c boolean?)]
  [signet-key-kid (-> signet-key? string?)]
  [signet-key-private (-> signet-key? jose:ed25519-private-key?)]
  [signet-key-public (-> signet-key? jose:ed25519-public-key?)]
  [make-signet-key
   (->* () (#:kid string? #:seed (and/c bytes? (lambda (b) (= (bytes-length b) 32))))
       signet-key?)]
  [signet-key-jwk (-> signet-key? jose:jwk-okp?)]
  [keyring? (-> any/c boolean?)]
  [make-keyring (-> (listof signet-key?) keyring?)]
  [keyring-signing-key (-> keyring? signet-key?)]
  [keyring-keys (-> keyring? (listof signet-key?))]
  [keyring-add! (-> keyring? signet-key? void?)]
  [keyring-jwks (-> keyring? (listof jose:jwk?))]
  [issue-id-token
   (->* (keyring? string? string? string?)
        (#:extra-claims hash? #:now exact-nonnegative-integer?
         #:ttl exact-nonnegative-integer?)
        string?)]))

(struct signet-key (kid private public))

;; Kids default to the first 96 bits of the public key, base64url:
;; derived, collision-free per key, stable across restarts.
(define (kid-for-public public)
  (jose:base64url-encode
   (subbytes (jose:ed25519-public-key-a public) 0 12)))

(define (make-signet-key #:kid [kid #f] #:seed [seed #f])
  (define-values (public private)
    (jose:make-ed25519-keypair (or seed (crypto-random-bytes 32))))
  (signet-key (or kid (kid-for-public public)) private public))

;; The public JWK (RFC 8037): kty OKP, crv Ed25519, x, kid, use sig.
(define (signet-key-jwk k)
  (jose:jwk-parse
   (jsexpr->string
    (hasheq 'kty "OKP"
            'crv "Ed25519"
            'x (jose:base64url-encode (jose:ed25519-public-key-a
                                       (signet-key-public k)))
            'kid (signet-key-kid k)
            'use "sig"))))

;; --- keyring ----------------------------------------------------------

(struct keyring ([keys #:mutable]))

(define (make-keyring keys)
  (unless (pair? keys)
    (raise-argument-error 'make-keyring "a non-empty list of keys" keys))
  (keyring keys))

;; The first key signs; the whole list verifies (overlap window).
(define (keyring-signing-key ring) (first (keyring-keys ring)))

(define (keyring-add! ring k)
  (set-keyring-keys! ring (cons k (keyring-keys ring))))

(define (keyring-jwks ring)
  (map signet-key-jwk (keyring-keys ring)))

;; --- ID tokens --------------------------------------------------------

;; OIDC Core section 2: iss, sub, aud, exp, iat are the minimum for
;; the code flow; nonce rides when the caller issued one (validated
;; by relying parties through oidc-client).
(define (issue-id-token ring issuer subject audience
                        #:extra-claims [extra #f]
                        #:now [now (current-seconds)]
                        #:ttl [ttl 300])
  (define key (keyring-signing-key ring))
  (define claims
    (let ([base (hasheq 'iss issuer
                        'sub subject
                        'aud audience
                        'exp (+ now ttl)
                        'iat now)])
      (if (and extra (hash? extra) (positive? (hash-count extra)))
          (for/fold ([acc base]) ([(k v) (in-hash extra)])
            (hash-set acc k v))
          base)))
  (jose:jws-sign
   (string->bytes/utf-8 (jsexpr->string claims))
   (hasheq 'kid (signet-key-kid key) 'typ "JWT")
   (signet-key-private key)
   #:alg 'EdDSA))

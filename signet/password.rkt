#lang racket/base

;; Password hashing for signet: PBKDF2-HMAC-SHA256 (RFC 8018 section
;; 5.2) over jose's public HMAC and SHA-256, encoded as
;; pbkdf2-sha256$<iterations>$<b64url salt>$<b64url dk>. The default
;; iteration count follows the OWASP 2024 guidance for PBKDF2-HMAC-
;; SHA256; the encoding carries the count so verification can migrate
;; parameters upward (password-hash-outdated? flags stored hashes that
;; lag the default, rehashing on the next successful login).
;; Verification is constant-time at the byte level (reduction, no
;; short-circuit) and total: wrong passwords and malformed stored
;; hashes both answer #f.

(require racket/contract racket/list racket/random racket/string)

(require (prefix-in jose: jose))

(provide
 (contract-out
  [default-pbkdf2-iterations exact-positive-integer?]
  [password-hash? (-> any/c boolean?)]
  [hash-password
   (->* (string?)
        (#:iterations exact-positive-integer? #:salt-length exact-positive-integer?)
        password-hash?)]
  [verify-password (-> string? (or/c password-hash? string?) boolean?)]
  [password-hash-iterations (-> password-hash? exact-positive-integer?)]
  [password-hash-outdated? (-> password-hash? boolean?)]
  [password-hash-encode (-> password-hash? string?)]
  [password-hash-parse (-> string? (or/c password-hash? #f))]))

;; OWASP password-storage cheat sheet (PBKDF2-HMAC-SHA256, 2024).
(define default-pbkdf2-iterations 600000)

(struct pbkdf2-hash (iterations salt dk) #:transparent)

(define (password-hash? v) (pbkdf2-hash? v))

(define (password-hash-iterations h) (pbkdf2-hash-iterations h))

;; Parameters are outdated when they lag the default.
(define (password-hash-outdated? h)
  (< (pbkdf2-hash-iterations h) default-pbkdf2-iterations))

;; RFC 8018 section 5.2: F(P, S, c, i) = HMAC(P, S || INT(i)),
;; DK = T1 || T2 || ... truncated to dkLen bytes.
(define (pbkdf2-dk password salt iterations dk-len)
  (define blocks (ceiling (/ dk-len 32)))
  (define out
    (apply bytes-append
           (for/list ([i (in-range 1 (add1 blocks))])
             (define u
               (jose:hmac-sha256 password
                                 (bytes-append salt (uint32 i))))
             (define t u)
             (for ([_ (in-range (sub1 iterations))])
               (set! u (jose:hmac-sha256 password u))
               (set! t (bytes-xor t u)))
             t)))
  (subbytes out 0 dk-len))

(define (uint32 i)
  (bytes (bitwise-and (arithmetic-shift i -24) 255)
         (bitwise-and (arithmetic-shift i -16) 255)
         (bitwise-and (arithmetic-shift i -8) 255)
         (bitwise-and i 255)))

(define (bytes-xor a b)
  (define out (make-bytes (bytes-length a)))
  (for ([i (in-range (bytes-length a))])
    (bytes-set! out i (bitwise-xor (bytes-ref a i) (bytes-ref b i))))
  out)

(define (hash-password password
                       #:iterations [iterations default-pbkdf2-iterations]
                       #:salt-length [salt-length 16])
  (define salt (crypto-random-bytes salt-length))
  (pbkdf2-hash
   iterations
   (jose:base64url-encode salt)
   (jose:base64url-encode (pbkdf2-dk (string->bytes/utf-8 password)
                                     salt iterations 32))))

(define (password-hash-encode h)
  (format "pbkdf2-sha256$~a$~a$~a"
          (pbkdf2-hash-iterations h) (pbkdf2-hash-salt h) (pbkdf2-hash-dk h)))

(define (password-hash-parse encoded)
  (define parts (and (string? encoded) (string-split encoded "$")))
  (and parts (= 4 (length parts))
       (string=? (first parts) "pbkdf2-sha256")
       (let ([iterations (string->number (second parts))]
             [salt (third parts)]
             [dk (fourth parts)])
         (and (exact-positive-integer? iterations)
              (regexp-match? #px"^[A-Za-z0-9_-]+$" salt)
              (regexp-match? #px"^[A-Za-z0-9_-]+$" dk)
              (pbkdf2-hash iterations salt dk)))))

;; Byte-level constant-time comparison (reduction, no early exit).
(define (bytes=-safe? a b)
  (and (= (bytes-length a) (bytes-length b))
       (= 0 (for/fold ([acc 0]) ([x (in-bytes a)] [y (in-bytes b)])
              (bitwise-ior acc (bitwise-xor x y))))))

;; Total over the struct and the encoded forms; anything malformed is
;; simply not a match.
(define (verify-password password stored)
  (define h
    (cond
      [(pbkdf2-hash? stored) stored]
      [(string? stored) (password-hash-parse stored)]
      [else #f]))
  (and h
       (let* ([salt (jose:base64url-decode (pbkdf2-hash-salt h))]
              [expected (jose:base64url-decode (pbkdf2-hash-dk h))]
              [actual
               (pbkdf2-dk (string->bytes/utf-8 password) salt
                          (pbkdf2-hash-iterations h)
                          (bytes-length expected))])
         (bytes=-safe? actual expected))))

;; Internal submodule: raw PBKDF2 for test vectors (jose sha2
;; precedent). Not part of the public surface.
(module+ internal
  (provide pbkdf2-dk))

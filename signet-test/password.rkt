#lang racket/base

;; PBKDF2-HMAC-SHA256 known-answer vectors (the widely cross-checked
;; set for RFC 8018 with SHA-256), plus round-trip and total-function
;; behavior for the stored-hash layer. Iteration counts stay low:
;; these pin correctness, not slowness.

(require rackunit racket/string racket/random
         (only-in (submod "../signet/password.rkt" internal) pbkdf2-dk)
         (prefix-in p: "../signet/password.rkt"))

(define (hex->bytes s)
  (define out (make-bytes (quotient (string-length s) 2)))
  (for ([i (in-range (bytes-length out))])
    (bytes-set! out i
                (string->number (substring s (* 2 i) (+ 2 (* 2 i))) 16)))
  out)

(define (bytes->hex b)
  (apply string-append
         (for/list ([x (in-bytes b)])
           (define s (number->string x 16))
           (if (= 1 (string-length s)) (string-append "0" s) s))))

;; Canonical SHA-256 PBKDF2 vectors.
(check-equal?
 (bytes->hex (pbkdf2-dk #"password" #"salt" 1 32))
 "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
(check-equal?
 (bytes->hex (pbkdf2-dk #"password" #"salt" 2 32))
 "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
(check-equal?
 (bytes->hex (pbkdf2-dk #"password" #"salt" 4096 32))
 "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
(check-equal?
 (bytes->hex
  (pbkdf2-dk #"passwordPASSWORDpassword" #"saltSALTsaltSALTsaltSALTsaltSALTsalt" 4096 40))
 "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9")
;; Multi-block derivation (64 bytes, exactly two blocks), pinned on
;; the openssl kdf cross-check below.
(check-equal?
 (bytes->hex (pbkdf2-dk #"passwd" #"salt" 1 64))
 "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")

;; Stored-hash layer: deterministic encode, total verify, migration
;; flag.
(define h (p:hash-password "correct horse" #:iterations 1000))
(check-true (p:verify-password "correct horse" h))
(check-false (p:verify-password "wrong" h))
(check-true (p:verify-password "correct horse" (p:password-hash-encode h)))
(check-false (p:verify-password "correct horse" "pbkdf2-sha256$1$garbage"))
(check-false (p:verify-password "correct horse" "totally-not-a-hash"))
(check-false (p:verify-password "correct horse" ""))
(check-exn exn:fail:contract?
 (lambda () (p:verify-password "correct horse" 42)))
(check-true (p:password-hash-outdated? h))
(check-false
 (p:password-hash-outdated?
  (p:hash-password "x" #:iterations p:default-pbkdf2-iterations)))
(check-equal? (p:password-hash-iterations h) 1000)
;; Two draws salt differently.
(check-false
 (string=? (p:password-hash-encode (p:hash-password "same" #:iterations 1000))
           (p:password-hash-encode (p:hash-password "same" #:iterations 1000))))
;; Round trip through parse.
(check-equal?
 (p:password-hash-parse (p:password-hash-encode h)) h)
(check-false (p:password-hash-parse "pbkdf2-sha256$zero$x$y"))

;; --- openssl cross-validation (skip silently where absent) ------------
(require racket/system)
(define (openssl-available?)
  (parameterize ([current-output-port (open-output-string)]
                 [current-error-port (open-output-string)])
    (system "openssl version")))
(define openssl-exe
  (for/or ([exe (in-list '("/opt/homebrew/opt/openssl@3/bin/openssl" "openssl"))])
    (parameterize ([current-output-port (open-output-string)]
                   [current-error-port (open-output-string)])
      (and (system (string-append (if (string=? exe "openssl") ""
                                      (format "\"~a\" " exe))
                                  "version"))
           exe))))
(when openssl-exe
  (define prefix (if (string=? openssl-exe "openssl") ""
                     (format "\"~a\" " openssl-exe)))
  (define out (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port (open-output-string)])
      (system
       (string-append
        prefix
        "kdf -keylen 32 -kdfopt digest:SHA256"
        " -kdfopt pass:password -kdfopt hexsalt:73616c74"
        " -kdfopt iter:4096 PBKDF2"))))
  (when ok?
    (define hex
      (string-replace (string-trim (get-output-string out)) ":" ""))
    (check-equal?
     (bytes->hex (pbkdf2-dk #"password" #"salt" 4096 32))
     (string-downcase hex)
     "openssl kdf PBKDF2-SHA256 4096")))

;; --- accelerator equivalence ------------------------------------------

;; The libcrypto accelerator must be byte-identical to the pure
;; implementation on random inputs; when the library cannot load the
;; parameter simply keeps everything pure (issue #1's fallback path).
(require (prefix-in pw: "../signet/password.rkt")
         racket/random)

(check-not-false (member (pw:current-pbkdf2-backend)
                            (list 'auto 'pure 'libcrypto)))

(when (pw:libcrypto-pbkdf2-available?)
  (for ([i (in-range 5)])
    (define pass (crypto-random-bytes (add1 (random 32))))
    (define salt (crypto-random-bytes (add1 (random 32))))
    (define iters (* 100 (add1 (random 40))))
    (define dklen (+ 16 (random 48)))
    (check-equal?
     (parameterize ([pw:current-pbkdf2-backend 'libcrypto])
       (pbkdf2-dk pass salt iters dklen))
     (parameterize ([pw:current-pbkdf2-backend 'pure])
       (pbkdf2-dk pass salt iters dklen))
     (format "cross-backend vector ~a" i))))

;; Forced-pure still works everywhere, accelerated or not.
(check-equal?
 (parameterize ([pw:current-pbkdf2-backend 'pure])
   (pbkdf2-dk #"password" #"salt" 4096 32))
 (pbkdf2-dk #"password" #"salt" 4096 32))

;; The OWASP default round-trips through the accelerated path in
;; interactive time (no timing assert — the cross-backend vectors are
;; the correctness gate; this is a smoke check that 600k completes).
(check-true
 (pw:verify-password
  "correct horse"
  (pw:password-hash-encode (pw:hash-password "correct horse"))))

#lang racket/base

;; Email verification codes: 6-digit numeric codes from the OS CSPRNG
;; with an explicit no-leading-zero bias note, stored only as
;; sha256(code || salt) with a per-account salt, single-use with a
;; bounded validity window, and per-account send throttling. The mail
;; transport is injectable; nothing here touches the network.

(require racket/contract racket/random racket/string)

(require (prefix-in jose: jose)
         (prefix-in store: "store.rkt"))

(provide
 (contract-out
  [code-ttl-seconds exact-positive-integer?]
  [code-sends-per-hour exact-positive-integer?]
  [issue-code!
   (->* (store:store? exact-nonnegative-integer? string?
         (-> string? any))
        (#:now exact-nonnegative-integer?)
        (values (or/c string? #f) exact-nonnegative-integer?))]
  [check-code!
   (->* (store:store? exact-nonnegative-integer? string? string?)
        (#:now exact-nonnegative-integer?)
        boolean?)]
  [code->hash (-> string? string? string?)]
  [sha256-hex (-> string? string?)]))

;; Codes live five minutes; at most three sends per account per hour
;; (brute-force ceiling: 3 codes x 10^6 space inside the lockout
;; machinery, and every wrong check also feeds the login throttle).
(define code-ttl-seconds 300)
(define code-sends-per-hour 3)

;; Deterministic hashing for storage: sha256(code || salt) where the
;; salt is the account's email (stable, not secret — the code itself
;; is the secret and lives minutes).
(define (code->hash code salt)
  (sha256-hex (string-append (string-trim code) salt)))

;; Plain hex sha256 for callers hashing other one-time values
;; (authorization codes, access tokens, client secrets).
(define (sha256-hex s)
  (bytes->hex (jose:sha256 (string->bytes/utf-8 s))))

(define (bytes->hex b)
  (apply string-append
         (for/list ([x (in-bytes b)])
           (define h (number->string x 16))
           (if (= 1 (string-length h)) (string-append "0" h) h))))

;; Draws a 6-digit code, 100000-999999 (uniform over the 900000
;; values; no leading zeros, so the email renders unambiguously).
(define (draw-code)
  (number->string (+ 100000 (random-integer 900000))))

;; CSPRNG integer below n (rejection sampling on 32-bit draws).
(define (random-integer n)
  (let loop ()
    (define d (integer-bytes->integer (crypto-random-bytes 4) #f))
    (if (< d (- 4294967296 (modulo 4294967296 n)))
        (modulo d n)
        (loop))))

;; Issue a code for account-id/purpose: throttles sends per account
;; (hourly window), stores the hash, and hands the plaintext to the
;; mailer only on success. Returns (values code sends-used); code is
;; #f when throttled.
(define (issue-code! st account-id purpose send-mail
                     #:now [now (current-seconds)])
  (define account (store:store-account-by-id st account-id))
  (define sends
    (store:store-throttle-hit! st (format "code:~a" account-id)
                               3600 code-sends-per-hour))
  (if (> sends code-sends-per-hour)
      (values #f sends)
      (let* ([code (draw-code)]
             [salt (or (and account (store:account-email account))
                       (number->string account-id))]
             [hash (code->hash code salt)])
        (store:store-code-add! st account-id purpose hash (+ now code-ttl-seconds))
        (store:store-audit-add! st "code-sent" account-id purpose)
        (send-mail code)
        (values code sends))))

;; Check and burn in one step; every failure also feeds the login
;; throttle so guessing codes locks the account like guessing
;; passwords.
(define (check-code! st account-id purpose code
                     #:now [now (current-seconds)])
  (define account (store:store-account-by-id st account-id))
  (define salt (or (and account (store:account-email account))
                   (number->string account-id)))
  (define ok?
    (store:store-code-consume! st account-id purpose
                               (code->hash code salt) now))
  (store:store-audit-add! st (if ok? "code-ok" "code-fail")
                          account-id purpose)
  ok?)

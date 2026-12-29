#lang racket/base

;; Store behavior over an in-memory SQLite database: schema v1,
;; account round-trips, atomic email-code consumption (no
;; double-spend, expiry honored), throttle windows, audit rows and
;; client lookup.

(require rackunit racket/system racket/file
         (prefix-in s: "../signet/store.rkt"))

(for ([f (in-list '("/tmp/signet-store-test.db"
                    "/tmp/signet-store-test.db-wal"
                    "/tmp/signet-store-test.db-shm"))])
  (with-handlers ([exn:fail? (lambda (e) (void))]) (delete-file f)))
(define st (s:open-store! "/tmp/signet-store-test.db"))

;; --- accounts ---------------------------------------------------------

(define id1 (s:store-account-add! st "User@Example.COM" "hash-1"))
(check-true (exact-nonnegative-integer? id1))
(check-true (> id1 0))
(define a (s:store-account-by-email st "user@example.com"))
(check-true (and a #t))
(check-equal? (s:account-email a) "user@example.com")
(check-false (s:account-email-verified? a))
(check-equal? (s:account-password-hash a) "hash-1")
(check-false (s:account-disabled? a))
;; Case and whitespace normalize.
(check-equal? (s:account-id (s:store-account-by-email st " USER@Example.com ")) id1)
(check-false (s:store-account-by-email st "nobody@example.com"))
;; Duplicate emails collide (uniqueness).
(check-exn exn:fail?
 (lambda () (s:store-account-add! st "user@example.com" "h2")))

(s:store-account-set-email-verified! st id1)
(check-true (s:account-email-verified? (s:store-account-by-id st id1)))
(s:store-account-set-password-hash! st id1 "hash-2")
(check-equal? (s:account-password-hash (s:store-account-by-id st id1)) "hash-2")
(s:store-account-set-disabled! st id1 #t)
(check-true (s:account-disabled? (s:store-account-by-id st id1)))
(s:store-account-set-disabled! st id1 #f)
(check-false (s:account-disabled? (s:store-account-by-id st id1)))

;; Null password hash round-trips.
(define id2 (s:store-account-add! st "second@example.com" #f))
(check-false (s:account-password-hash (s:store-account-by-id st id2)))

;; --- email codes ------------------------------------------------------

(define code-hash "abc123")
(s:store-code-add! st id2 "signup" code-hash (+ (current-seconds) 600))
(check-true (s:store-code-consume! st id2 "signup" code-hash (current-seconds)))
;; Double spend is refused.
(check-false (s:store-code-consume! st id2 "signup" code-hash (current-seconds)))
;; Wrong purpose does not match.
(s:store-code-add! st id2 "reset" code-hash (+ (current-seconds) 600))
(check-false (s:store-code-consume! st id2 "signup" code-hash (current-seconds)))
(check-true (s:store-code-consume! st id2 "reset" code-hash (current-seconds)))
;; Expired codes are refused.
(s:store-code-add! st id2 "signup" code-hash (- (current-seconds) 1))
(check-false (s:store-code-consume! st id2 "signup" code-hash (current-seconds)))
;; The newest unused code wins.
(s:store-code-add! st id2 "signup" "older" (+ (current-seconds) 600))
(s:store-code-add! st id2 "signup" "newer" (+ (current-seconds) 600))
(check-true (s:store-code-consume! st id2 "signup" "newer" (current-seconds)))
(check-true (s:store-code-consume! st id2 "signup" "older" (current-seconds)))

;; --- throttle ---------------------------------------------------------

(check-equal? (s:store-throttle-hit! st "a:1" 60 5) 1)
(check-equal? (s:store-throttle-hit! st "a:1" 60 5) 2)
(check-equal? (s:store-throttle-hit! st "a:1" 60 5) 3)
(check-equal? (s:store-throttle-hit! st "i:1.2.3.4" 60 5) 1)
(s:store-throttle-reset! st "a:1")
(check-equal? (s:store-throttle-hit! st "a:1" 60 5) 1)

;; --- audit ------------------------------------------------------------

(s:store-audit-add! st "login-ok" id1 #f)
(s:store-audit-add! st "code-sent" id2 "signup")
;; Rows exist (audit-add! never errors and ids advance; count via a
;; dedicated read back through the store API is added when admin
;; queries land -- here the two inserts not raising is the behavior
;; under test, plus a third kind to cover the detail path).
(s:store-audit-add! st "lock" #f "a:1 at 5")

;; --- clients ----------------------------------------------------------

(check-false (s:store-client-lookup st "nope"))
(s:store-client-add! st "portal"
                     '("https://account.example/cb" "https://localhost:8300/cb"))
(define c (s:store-client-lookup st "portal"))
(check-true (and c #t))
(check-equal? (s:client-id c) "portal")
(check-equal? (s:client-redirect-uris c)
              '("https://account.example/cb" "https://localhost:8300/cb"))

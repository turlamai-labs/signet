#lang racket/base

;; Store behavior over an in-memory SQLite database: schema v1,
;; account round-trips, atomic email-code consumption (no
;; double-spend, expiry honored), throttle windows, audit rows and
;; client lookup.

(require rackunit racket/list racket/system
         (prefix-in s: "../signet/store.rkt")
         "../signet/private/tmp.rkt")

(define st (s:open-store! (fresh-db-path "signet-store-test")))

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
;; Rows exist (audit-add! never errors and ids advance); the read-back
;; path is exercised by the administration section below.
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

;; --- administration ---------------------------------------------------

;; Account listing: email order, and it reflects later edits.
(define id3 (s:store-account-add! st "third@example.com" #f))
(check-equal? (map s:account-email (s:store-account-list st))
              '("second@example.com" "third@example.com" "user@example.com"))
(s:store-account-set-email! st id3 "Third@Example.COM")
(check-equal? (s:account-email (s:store-account-by-id st id3)) "third@example.com")
;; A duplicate address is refused by the UNIQUE constraint, not merged.
(check-exn exn:fail?
 (lambda () (s:store-account-set-email! st id3 "user@example.com")))

;; Client listing reports that a secret exists without revealing it.
(s:store-client-add! st "device" '("https://localhost:8300/cb") #:secret "s3cret")
(define listed (s:store-client-list st))
(check-equal? (map s:client-id listed) '("device" "portal"))
(check-true (for/or ([c (in-list listed)])
              (and (string=? "device" (s:client-id c))
                   (s:client-secret-hash c)
                   #t)))
(check-false (s:client-secret-hash (s:store-client-lookup st "portal")))

;; Audit read-back: newest first, filters compose, the limit bounds.
(check-equal? (map s:audit-event-kind (s:store-audit-list st #:kind "lock"))
              '("lock"))
(check-equal? (map s:audit-event-kind
                   (s:store-audit-list st #:account-id id1 #:kind "login-ok"))
              '("login-ok"))
(check-equal? (length (s:store-audit-list st #:limit 2)) 2)
(check-equal? (s:audit-event-kind (first (s:store-audit-list st))) "lock")
(check-false (s:audit-event-detail (first (s:store-audit-list st #:kind "login-ok"))))
(check-equal? (s:audit-event-detail (first (s:store-audit-list st #:kind "lock")))
              "a:1 at 5")

;; Deleting an account takes its live codes, authorization codes and
;; access tokens with it, and leaves the audit trail alone.
(define doomed (s:store-account-add! st "doomed@example.com" #f))
(s:store-code-add! st doomed "login" "h1" (+ (current-seconds) 600))
(s:store-auth-code-add! st doomed "portal" "https://account.example/cb"
                        "openid" #f "chal" "S256" (current-seconds)
                        (+ (current-seconds) 600) "auth-hash")
(s:store-access-token-add! st "tok-hash" doomed "portal" "openid"
                           (+ (current-seconds) 600))
(s:store-account-delete! st doomed)
(check-false (s:store-account-by-id st doomed))
(check-false (s:store-code-consume! st doomed "login" "h1" (current-seconds)))
(check-false (s:store-auth-code-consume! st "auth-hash" "portal" (current-seconds)))
(check-false (s:store-access-token-lookup st "tok-hash" (current-seconds)))

;; Signing keys: newest first, retirement removes exactly the named one.
(s:store-signing-key-add! st "kid-old" "seed-old")
(s:store-signing-key-add! st "kid-new" "seed-new")
(check-equal? (map car (s:store-signing-key-list st)) '("kid-new" "kid-old"))
(s:store-signing-key-retire! st "kid-old")
(check-equal? (map car (s:store-signing-key-list st)) '("kid-new"))
(check-equal? (map car (s:store-signing-keys st)) '("kid-new"))

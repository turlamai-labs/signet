#lang racket/base

;; The admin console's gate: a login that needs two independent factors
;; (the account password and a live mailbox code), and server-side
;; sessions so "sign out" and revocation actually end access. Nothing here
;; decides what an admin may do — that is the is_admin flag in the store,
;; set from the CLI only.

(require racket/contract racket/string racket/list racket/random)

(require (prefix-in jose: jose)
         (prefix-in store: "store.rkt")
         (prefix-in pw: "password.rkt")
         (prefix-in codes: "codes.rkt"))

(provide
 (contract-out
  [admin-session-ttl-seconds exact-positive-integer?]
  [admin-login!
   (->* (store:store? string? string? string?)
        (#:now exact-nonnegative-integer?)
        (or/c exact-nonnegative-integer? #f))]
  [admin-session-open!
   (->* (store:store? exact-nonnegative-integer?)
        (#:now exact-nonnegative-integer?)
        (values string? string?))]
  [admin-session-lookup
   (->* (store:store? (or/c string? #f))
        (#:now exact-nonnegative-integer?)
        (or/c store:admin-session? #f))]
  [admin-session-close! (-> store:store? (or/c string? #f) void?)]
  [admin-attempt-limit exact-positive-integer?]
  [admin-attempt-window-seconds exact-positive-integer?]))

;; Long enough to run a review pass, short enough that a forgotten tab
;; stops being a key. Twelve hours, absolute — no sliding renewal.
(define admin-session-ttl-seconds 43200)

;; Guessing either factor is a credential attack; same five-in-fifteen
;; window the user login uses, keyed separately so locking the console does
;; not lock the owner's normal login.
(define admin-attempt-limit 5)
(define admin-attempt-window-seconds 900)

(define (non-empty-string? s) (and (string? s) (positive? (string-length s))))

;; 256-bit opaque token; only its sha256 rests in the store, so a database
;; copy cannot be replayed as a cookie.
(define (new-token)
  (jose:base64url-encode (crypto-random-bytes 32)))

;; Returns the admin's account id, or #f. Every failure looks the same
;; from the form; the audit row says which one it was.
(define (admin-login! st email password code #:now [now (current-seconds)])
  (define address (string-downcase (string-trim (or email ""))))
  (define key (format "admin-login:~a" address))
  (define attempts
    (store:store-throttle-hit! st key admin-attempt-window-seconds
                               admin-attempt-limit))
  (cond
    [(> attempts admin-attempt-limit)
     (store:store-audit-add! st "admin-login-throttled" #f address)
     #f]
    [else
     (define account (store:store-account-by-email st address))
     (cond
       [(not account) (fail-admin-login st #f address)]
       [(or (store:account-disabled? account) (not (store:account-admin? account)))
        (fail-admin-login st account address)]
       [(or (not (non-empty-string? password))
            (not (store:account-password-hash account)))
        (fail-admin-login st account address)]
       [(not (pw:verify-password password (store:account-password-hash account)))
        (fail-admin-login st account address)]
       [(or (not (non-empty-string? code))
            (not (codes:check-code! st (store:account-id account) "login" code
                                    #:now now)))
        (fail-admin-login st account address)]
       [else
        (store:store-throttle-reset! st key)
        (store:store-audit-add! st "admin-login-ok" (store:account-id account) address)
        (store:account-id account)])]))

(define (fail-admin-login st account address)
  (store:store-audit-add! st "admin-login-fail"
                          (and account (store:account-id account)) address)
  #f)

;; Opens a session and returns (values cookie-token csrf-token): the cookie
;; token is shown to the browser once, the csrf token rides every form.
(define (admin-session-open! st account-id #:now [now (current-seconds)])
  (define token (new-token))
  (define csrf (new-token))
  (store:store-admin-session-add! st account-id (codes:sha256-hex token) csrf
                                  (+ now admin-session-ttl-seconds))
  (values token csrf))

;; A valid session needs the row to be live *and* the account to still be an
;; enabled admin: demoting or disabling from the CLI ends access on the next
;; request instead of at the cookie's expiry.
(define (admin-session-lookup st token #:now [now (current-seconds)])
  (define session
    (and (non-empty-string? token)
         (store:store-admin-session-lookup st (codes:sha256-hex token) now)))
  (cond
    [(not session) #f]
    [else
     (define account (store:store-account-by-id st
                                                (store:admin-session-account-id session)))
     (cond
       [(and account (store:account-admin? account)
             (not (store:account-disabled? account)))
        session]
       [else
        (store:store-admin-session-delete! st (codes:sha256-hex token))
        #f])]))

(define (admin-session-close! st token)
  (when (non-empty-string? token)
    (store:store-admin-session-delete! st (codes:sha256-hex token))))

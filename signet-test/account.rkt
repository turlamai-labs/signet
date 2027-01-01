#lang racket/base

;; The two surfaces past pure login: self-service (password reset, the
;; mailed device list, sign-out-everywhere) and the admin console
;; (two-factor login, server-side sessions, disable/enable/delete). The
;; tests below fix the load-bearing behaviours: a reset burns the code,
;; ends every session, and refuses a disabled account; a link expires and
;; cannot be forged across purposes; an admin session dies when the
;; account stops being an enabled admin.

(require rackunit racket/string racket/list json
         (only-in web-server/http response-code)
         (prefix-in st: "../signet/store.rkt")
         (prefix-in f: "../signet/flow.rkt")
         (prefix-in ad: "../signet/admin.rkt")
         (prefix-in pw: "../signet/password.rkt")
         (prefix-in tok: "../signet/tokens.rkt")
         (prefix-in m: "../signet/mail.rkt")
         (prefix-in cd: "../signet/codes.rkt")
         (prefix-in h: "../signet/http.rkt")
         (prefix-in s: "../signet/service.rkt")
         "../signet/private/tmp.rkt")

(define issuer "https://id.example.com")
(define redirect-uri "https://app.example.com/cb")

(define fake-sender
  (m:make-mail-sender "smtp.example.com" 465 "key" "secret"
                      #:hostname "id.example.com"))

(define (fresh-store!)
  (st:open-store! (fresh-db-path "signet-account-test")))

(define (make-account! store email [password "correct horse battery"])
  (st:store-account-add!
   store email
   (pw:password-hash-encode (pw:hash-password password #:iterations 1000))))

;; --- store: schema v4 additions ---------------------------------------

(let ([store (fresh-store!)])
  ;; Accounts default to non-admin: the flag cannot appear by accident.
  (define id (make-account! store "one@example.com"))
  (check-false (st:account-admin? (st:store-account-by-id store id)))
  (check-false (st:account-admin? (first (st:store-account-list store))))
  (st:store-account-set-admin! store id #t)
  (check-true (st:account-admin? (st:store-account-by-id store id)))
  (check-true (st:account-admin? (first (st:store-account-list store))))
  (st:store-account-set-admin! store id #f)
  (check-false (st:account-admin? (st:store-account-by-id store id)))

  ;; Login events: newest first, with the limit honoured.
  (st:store-login-event-add! store id "Firefox on macOS" "app")
  (st:store-login-event-add! store id "Safari on iOS" #f)
  (st:store-login-event-add! store id #f "cli")
  (define events (st:store-login-events store id))
  (check-equal? (length events) 3)
  (check-equal? (st:login-event-user-agent (first events)) #f)
  (check-equal? (st:login-event-client-id (first events)) "cli")
  (check-equal? (st:login-event-user-agent (second events)) "Safari on iOS")
  (check-equal? (st:login-event-client-id (second events)) #f)
  (check-equal? (length (st:store-login-events store id #:limit 2)) 2)

  ;; Revocation counts what it dropped and leaves nothing behind.
  (check-equal? (st:store-account-tokens-revoke! store id) 0))

;; Deleting an account takes its login events and admin sessions with it.
(let ([store (fresh-store!)])
  (define id (make-account! store "gone@example.com"))
  (st:store-login-event-add! store id "curl" "app")
  (st:store-admin-session-add! store id "hash-gone" "csrf-gone" 9999999999)
  (st:store-account-delete! store id)
  (check-equal? (st:store-login-events store id) '())
  (check-false (st:store-admin-session-lookup store "hash-gone"
                                              (current-seconds))))

;; Sessions: insert, find while live, gone after expiry, gone after delete.
(let ([store (fresh-store!)])
  (define id (make-account! store "sess@example.com"))
  (define now (current-seconds))
  (st:store-admin-session-add! store id "h1" "c1" (+ now 60))
  (define live (st:store-admin-session-lookup store "h1" now))
  (check-pred st:admin-session? live)
  (check-equal? (st:admin-session-account-id live) id)
  (check-equal? (st:admin-session-csrf live) "c1")
  (check-false (st:store-admin-session-lookup store "h1" (+ now 120)))
  (st:store-admin-session-delete! store "h1")
  (check-false (st:store-admin-session-lookup store "h1" now)))

;; --- flow: password reset -------------------------------------------

(let* ([store (fresh-store!)]
       [id (make-account! store "reset@example.com" "old password here")])
  ;; One mail for a real address, none for an unknown one: same 'ok either
  ;; way, so the form cannot be used to test which addresses exist.
  (define sent 0)
  (check-eq? (f:request-reset-code! store fake-sender "reset@example.com"
                                    #:send (lambda args (set! sent (add1 sent))))
             'ok)
  (check-equal? sent 1)
  (check-eq? (f:request-reset-code! store fake-sender "ghost@example.com"
                                    #:send (lambda args (set! sent (add1 sent))))
             'ok)
  (check-equal? sent 1)

  ;; The code the reset form would carry, drawn the way the service draws it.
  (define-values (code _sends)
    (cd:issue-code! store id "reset" (lambda (c) (void))))
  (check-pred string? code)

  ;; A wrong code changes nothing.
  (check-eq? (f:reset-password! store "reset@example.com" "000000"
                                "brand new password" #:now (current-seconds))
             'bad-code)

  ;; A short password is refused before the code is even looked at.
  (check-eq? (f:reset-password! store "reset@example.com" code "short")
             'weak-password)

  (define new-password "brand new password")
  (check-eq? (f:reset-password! store "reset@example.com" code new-password)
             'ok)
  (define account (st:store-account-by-email store "reset@example.com"))
  (check-true (pw:verify-password new-password
                                  (st:account-password-hash account)))
  (check-true (st:account-email-verified? account))
  ;; The same code cannot be replayed.
  (check-eq? (f:reset-password! store "reset@example.com" code
                                "another good password")
             'bad-code)

  ;; Unknown addresses and disabled accounts never take a reset.
  (check-eq? (f:reset-password! store "nobody@example.com" "123456"
                                "whatever password")
             'unknown)
  (st:store-account-set-disabled! store (st:account-id account) #t)
  (check-eq? (f:reset-password! store "reset@example.com" "123456"
                                "whatever password")
             'disabled))

;; --- flow: account link ---------------------------------------------

(let ([store (fresh-store!)])
  (define ring (tok:make-keyring (list (tok:make-signet-key))))
  (define id (make-account! store "link@example.com"))
  (define now 1000000)
  (define token (f:sign-account-link ring id #:now now))
  (check-equal? (f:verify-account-link ring token #:now now) id)
  (check-false (f:verify-account-link ring token #:now (+ now 3600)))
  ;; Tampering with the signature is caught, not guessed.
  (check-false (f:verify-account-link ring (string-append token "x") #:now now))
  (check-false (f:verify-account-link ring "" #:now now))
  ;; An ID token is a different purpose and must not open the page.
  (define id-token (tok:issue-id-token ring issuer "1" "app" #:now now))
  (check-false (f:verify-account-link ring id-token #:now now)))

;; Sign-out-everywhere drops bearer tokens and writes one audit row.
(let ([store (fresh-store!)])
  (define id (make-account! store "revoke@example.com"))
  (define dropped (f:revoke-account-sessions! store id #:reason "self-service"))
  (check-equal? dropped 0)
  (define kinds (map st:audit-event-kind (st:store-audit-list store #:limit 5)))
  (check-true (and (member "sessions-revoked" kinds) #t)))

;; --- admin gate ------------------------------------------------------

(let ([store (fresh-store!)])
  (define id (make-account! store "root@example.com" "root password here"))
  (define now (current-seconds))
  ;; Three codes per account per hour is the issue-code! budget, so the
  ;; tests spend them where a valid code is actually required.
  (define (fresh-code)
    (define-values (code _sends)
      (cd:issue-code! store id "login" (lambda (c) (void)) #:now now))
    code)

  ;; Not an admin: no amount of correct credentials opens the console.
  (check-false (ad:admin-login! store "root@example.com" "root password here"
                                (fresh-code) #:now now))

  (st:store-account-set-admin! store id #t)

  ;; Both factors are required: a wrong password fails before the code is
  ;; read, and a wrong code fails after it.
  (check-false (ad:admin-login! store "root@example.com" "wrong password"
                                "123456" #:now now))
  (check-false (ad:admin-login! store "root@example.com" "root password here"
                                "123456" #:now now))
  ;; Unknown addresses look exactly the same.
  (check-false (ad:admin-login! store "ghost@example.com" "root password here"
                                "123456" #:now now))
  (check-equal? (ad:admin-login! store "root@example.com" "root password here"
                                 (fresh-code) #:now now)
                id)

  ;; A session ends the moment the account stops being an enabled admin.
  (define-values (token csrf) (ad:admin-session-open! store id #:now now))
  (check-true (string? token))
  (check-true (string? csrf))
  (check-false (string=? token csrf))
  (check-pred st:admin-session? (ad:admin-session-lookup store token #:now now))

  (st:store-account-set-disabled! store id #t)
  (check-false (ad:admin-session-lookup store token #:now now))

  (st:store-account-set-disabled! store id #f)
  (define-values (t2 c2) (ad:admin-session-open! store id #:now now))
  (st:store-account-set-admin! store id #f)
  (check-false (ad:admin-session-lookup store t2 #:now now))

  ;; close! is idempotent and tolerates a missing cookie.
  (ad:admin-session-close! store token)
  (ad:admin-session-close! store #f)
  (check-false (ad:admin-session-lookup store token #:now now)))

;; --- service handlers -------------------------------------------------

(define (make-context!)
  (define cfg
    (s:load-config #:getenv (lambda (name)
                              (case name
                                [("SIGNET_DB")
                                 (fresh-db-path "signet-service-account")]
                                [("SIGNET_ISSUER") issuer]
                                [else #f]))))
  (s:make-context cfg #:send (lambda args #t)))

(let ([ctx (make-context!)])
  (define store (s:context-store ctx))
  (st:store-client-add! store "app" (list redirect-uri))
  (define id (make-account! store "user@example.com"))

  (check-equal? (response-code (s:handle-reset-get ctx)) 200)
  (check-equal? (response-code (s:handle-account-get ctx '())) 200)
  (check-equal? (response-code (s:handle-admin-get ctx '())) 200)

  ;; A login records the user agent that made it 鈥?the data "your
  ;; devices" shows.
  (define ar (f:authorize-request-validate
              store
              `(("client_id" . "app")
                ("redirect_uri" . ,redirect-uri)
                ("response_type" . "code")
                ("scope" . "openid email")
                ("state" . "st")
                ("code_challenge" . "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
                ("code_challenge_method" . "S256"))))
  (define request (f:encode-auth-request (s:context-ring ctx) ar))
  (define response
    (s:handle-authorize-post
     ctx `(("request" . ,request)
           ("email" . "user@example.com")
           ("password" . "correct horse battery")
           ("intent" . "login"))
     #:user-agent "Firefox/128 on Windows"))
  (check-equal? (response-code response) 302)
  (define events (st:store-login-events store id))
  (check-equal? (length events) 1)
  (check-equal? (st:login-event-user-agent (first events))
                "Firefox/128 on Windows")

  ;; The admin console refuses actions without a session, and leaves the
  ;; account untouched when it does.
  (check-equal? (response-code
                 (s:handle-admin-action ctx `(("action" . "delete")
                                              ("email" . "user@example.com"))
                                        #:cookie #f))
                200)
  (check-pred st:account? (st:store-account-by-id store id)))

;; HTML escaping is the guard between a device label and the page.
(check-equal? (h:html-escape "<script>alert('x')</script>")
              "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;")
(check-equal? (h:html-escape #f) "")
(check-equal? (h:utc-stamp 0) "1970-01-01 00:00 UTC")

#lang racket/base

;; Device authorization (RFC 8628). A television, a CLI, a set-top box: these
;; have no browser and no safe place for a refresh token, so the flow splits
;; in two. The device gets a long code of its own plus a short code meant to
;; be read aloud; a person types the short code somewhere they are already
;; logged in and says yes. The properties pinned here are the ones a product
;; leans on: the short code is the only bridge between the two surfaces, the
;; poll answers follow the RFC's four states, each state is spent at most
;; once, and a token minted this way is an ordinary user token.

(require rackunit racket/string racket/list json
         web-server/http
         (prefix-in f: "../signet/flow.rkt")
         (prefix-in st: "../signet/store.rkt")
         (prefix-in svc: "../signet/service.rkt")
         "../signet/private/tmp.rkt"
         (prefix-in pw: "../signet/password.rkt")
         (prefix-in tok: "../signet/tokens.rkt")
         (prefix-in h: "../signet/http.rkt"))

(define issuer "https://id.example.com")
(define ring (tok:make-keyring (list (tok:make-signet-key))))
(define secret "s3cret-32-bytes-aaaaaaaaaaaaaa")
(define password "correct horse")

;; --- a world on a fixed clock -----------------------------------------

(define (make-world #:scope [scope "openid offline_access"]
                    #:client-secret [client-secret #f])
  (define store (st:open-store! (fresh-db-path "signet-device-test")))
  (st:store-client-add! store "tv" '() #:secret client-secret #:scope scope)
  (st:store-account-add!
   store "user@example.com"
   (pw:password-hash-encode (pw:hash-password password #:iterations 1000)))
  store)

(define (authorize store #:now [now 2000000] #:client [client "tv"]
                   #:scope [scope "openid offline_access"])
  (f:device-authorize! store client scope #:now now))

(define (poll store grant #:now [now 2000000] #:client [client "tv"])
  (f:device-code-poll! store ring issuer client
                       (and (f:device-grant? grant)
                            (f:device-grant-device-code grant))
                       #:now now))

(define (row-of store grant #:now [now 2000000])
  (f:device-lookup-user-code store
                             (and (f:device-grant? grant)
                                  (f:device-grant-user-code grant))
                             #:now now))

;; --- the grant the device receives ------------------------------------

(define world (make-world))
(define grant (authorize world))

(check-pred f:device-grant? grant)
(check-true (and (string? (f:device-grant-device-code grant))
                 (>= (string-length (f:device-grant-device-code grant)) 40)))
;; Minutes, not hours: the person is standing next to the device.
(check-equal? (f:device-grant-expires-in grant) f:device-code-ttl-seconds)
(check-equal? (f:device-grant-interval grant) 5)
;; The short code is typed by hand, so it is short, grouped, and made of an
;; alphabet with no vowels and no look-alike characters.
(check-true (regexp-match? #px"^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$"
                           (f:device-grant-user-code grant)))

;; The row behind it starts pending, with the scope that was actually
;; granted, no account yet, and no poll on the clock.
(define initial (row-of world grant))
(check-pred st:device-code? initial)
(check-eq? (st:device-code-status initial) 'pending)
(check-equal? (st:device-code-scope initial) "openid offline_access")
(check-false (st:device-code-account-id initial))
(check-false (st:device-code-last-poll-at initial))

;; --- who may ask, and for what ----------------------------------------

(define unknown (authorize world #:client "nobody"))
(check-pred f:oauth-failure? unknown)
(check-equal? (f:oauth-failure-error unknown) "invalid_client")
(check-equal? (f:oauth-failure-status unknown) 400)

;; Scope is bounded by the client's registration: a device cannot talk its
;; way into another product's scopes by asking for them.
(let ([over (authorize world #:scope "openid admin")])
  (check-equal? (f:oauth-failure-error over) "invalid_scope")
  (check-equal? (f:oauth-failure-status over) 400))
(let ([narrow (authorize world #:scope "openid")])
  (check-pred f:device-grant? narrow)
  (check-equal? (st:device-code-scope (row-of world narrow)) "openid"))
;; Asking for nothing means the whole allowlist.
(check-equal? (st:device-code-scope (row-of world (authorize world #:scope "")))
              "openid offline_access")

;; --- reading the short code -------------------------------------------

;; Hyphens and case are conveniences of the screen the code is read from;
;; both are dropped before the lookup.
(define typed (string-downcase (string-replace (f:device-grant-user-code grant)
                                               "-" "")))
(check-pred st:device-code? (f:device-lookup-user-code world typed #:now 2000000))
(check-false (f:device-lookup-user-code world "ZZZZ-ZZZZ" #:now 2000000))
(check-false (f:device-lookup-user-code world "" #:now 2000000))
;; A minute past its life it is gone, not pending.
(check-false (f:device-lookup-user-code world typed #:now 2000601))

;; --- polling: the RFC's four answers -----------------------------------

(define pending-answer (poll world grant))
(check-pred f:oauth-failure? pending-answer)
(check-equal? (f:oauth-failure-error pending-answer) "authorization_pending")
(check-equal? (f:oauth-failure-status pending-answer) 400)

;; A device that ignores the interval is told to slow down, and the interval
;; it is judged against goes up by five seconds — the same poll again is
;; still too fast.
(let ([too-fast (poll world grant #:now 2000000)])
  (check-equal? (f:oauth-failure-error too-fast) "slow_down")
  (check-equal? (st:device-code-interval (row-of world grant #:now 2000000)) 10)
  (check-equal? (f:oauth-failure-error (poll world grant #:now 2000005))
                "slow_down"))
;; Once it waits the interval it is answered normally again.
(check-equal? (f:oauth-failure-error (poll world grant #:now 2000020))
              "authorization_pending")

;; A code belongs to the client it was issued to.
(check-equal? (f:oauth-failure-error (poll world grant #:now 2000020
                                           #:client "other"))
              "invalid_grant")
(check-equal? (f:oauth-failure-error
               (f:device-code-poll! world ring issuer "tv" "not-a-code"
                                    #:now 2000020))
              "invalid_grant")

;; Past its life the device is told so, in the RFC's word for it.
(let ([late (authorize world #:now 2000000)])
  (check-equal? (f:oauth-failure-error (poll world late #:now 2000601))
                "expired_token"))

;; --- approving ---------------------------------------------------------

;; Approving is a login: a wrong password is the same answer the sign-in
;; form gives, and the grant stays pending.
(check-equal? (f:device-approve! world (f:device-grant-user-code grant)
                                 "user@example.com" "wrong" #f
                                 #:now 2000000)
              'bad-credentials)
(check-eq? (st:device-code-status (row-of world grant #:now 2000000)) 'pending)
(check-equal? (f:device-approve! world "ZZZZ-ZZZZ" "user@example.com" password #f
                                 #:now 2000000)
              'unknown-code)

(check-equal? (f:device-approve! world (f:device-grant-user-code grant)
                                 "user@example.com" password #f
                                 #:now 2000000)
              'approved)
(define approved-row (row-of world grant #:now 2000000))
(check-eq? (st:device-code-status approved-row) 'approved)
(check-equal? (st:device-code-account-id approved-row) 1)
;; A closed grant does not take a second decision, so a denial cannot be
;; replayed into an approval.
(check-equal? (f:device-approve! world (f:device-grant-user-code grant)
                                 "user@example.com" password #f
                                 #:now 2000000)
              'closed)

;; --- redeeming ---------------------------------------------------------

(define issued (poll world grant #:now 2000040))
(check-pred f:token-success? issued)
(check-true (and (string? (f:token-success-access-token issued)) #t))
(check-equal? (f:token-success-scope issued) "openid offline_access")
;; A device that asked for sign-in state gets an ID token, and one that
;; asked to stay signed in gets a refresh half.
(check-true (and (string? (f:token-success-id-token issued)) #t))
(check-true (and (string? (f:token-success-refresh-token issued)) #t))

;; It is a user token: userinfo answers with the person, not the device.
(define info (f:userinfo world (f:token-success-access-token issued)
                         #:now 2000040))
(check-pred hash? info)
(check-equal? (hash-ref info 'email) "user@example.com")

;; The refresh half works like any other device session.
(let ([renewed (f:token-exchange! world ring issuer "tv" #f
                                  `(("grant_type" . "refresh_token")
                                    ("refresh_token" .
                                     ,(f:token-success-refresh-token issued)))
                                  #:now 2000200)])
  (check-pred f:token-success? renewed)
  (check-equal? (f:token-success-scope renewed) "openid offline_access"))

;; And the device code itself is spent: replaying it mints nothing.
(let ([replay (poll world grant #:now 2000050)])
  (check-pred f:oauth-failure? replay)
  (check-equal? (f:oauth-failure-error replay) "invalid_grant"))

;; A confidential client still has to prove itself at the token endpoint,
;; even when the grant came from a person approving a code.
(let* ([closed-world (make-world #:client-secret secret)]
       [g (authorize closed-world)]
       [attempt (f:token-exchange!
                 closed-world ring issuer "tv" #f
                 `(("grant_type" . ,f:device-code-grant-type)
                   ("device_code" . ,(f:device-grant-device-code g)))
                 #:now 2000000)])
  (check-pred f:oauth-failure? attempt)
  (check-equal? (f:oauth-failure-error attempt) "invalid_client")
  (check-equal? (f:oauth-failure-status attempt) 401))

;; --- denying ------------------------------------------------------------

(let* ([w (make-world)]
       [g (authorize w)])
  (check-equal? (f:device-approve! w (f:device-grant-user-code g)
                                   "user@example.com" password #f
                                   #:approve? #f #:now 2000000)
                'denied)
  ;; A denial is final: the device is told the user said no, and stays told.
  (check-equal? (f:oauth-failure-error (poll w g #:now 2000000))
                "access_denied")
  (check-equal? (f:oauth-failure-error (poll w g #:now 2000030))
                "access_denied")
  ;; And it cannot be talked back into an approval.
  (check-equal? (f:device-approve! w (f:device-grant-user-code g)
                                   "user@example.com" password #f
                                   #:now 2000040)
                'closed))

;; --- the person-facing surfaces ----------------------------------------

;; Driven through the service handlers, so the pages a browser and a pair of
;; glasses actually get are the ones under test. This world runs on the real
;; clock: a grant made now is alive now.
(define ctx
  (svc:make-context (svc:load-config
                     #:getenv (lambda (name)
                                (case name
                                  [("SIGNET_ISSUER") issuer]
                                  [("SIGNET_DB") (fresh-db-path "signet-device-pages")]
                                  [else #f])))
                    #:send (lambda args (void))))
(define pstore (svc:context-store ctx))
(st:store-client-add! pstore "phone" '() #:secret #f #:scope "openid email")
(st:store-account-add! pstore "user@example.com"
                       (pw:password-hash-encode
                        (pw:hash-password password #:iterations 1000)))

(define (body-bytes resp)
  (define o (open-output-bytes))
  ((response-output resp) o)
  (get-output-bytes o))

(define (html-of resp) (bytes->string/utf-8 (body-bytes resp)))

(define discovery (h:discovery-document issuer))
(check-equal? (hash-ref discovery 'device_authorization_endpoint)
              (string-append issuer "/device_authorization"))
(check-true
 (and (member f:device-code-grant-type
              (hash-ref discovery 'grant_types_supported))
      #t))

(define start
  (svc:handle-device-authorization ctx
                                   (list (cons "client_id" "phone"))
                                   #f))
(check-equal? (response-code start) 200)
(define document (read-json (open-input-string (html-of start))))
(check-true (and (string? (hash-ref document 'device_code)) #t))
(check-equal? (hash-ref document 'verification_uri)
              (string-append issuer "/device"))
(check-true (string-contains? (hash-ref document 'verification_uri_complete)
                             (hash-ref document 'user_code)))
(check-equal? (hash-ref document 'expires_in) 600)
(check-equal? (hash-ref document 'interval) 5)

;; Unknown client at the device endpoint: an OAuth error document, not a page.
(define no-client
  (svc:handle-device-authorization ctx (list (cons "client_id" "nobody")) #f))
(check-equal? (response-code no-client) 400)

;; An empty code shows the typing form.
(let ([page (svc:handle-device-get ctx '())])
  (check-equal? (response-code page) 200)
  (check-true (string-contains? (html-of page) "设备登录"))
  (check-true (string-contains? (html-of page) "name=\"user_code\"")))

;; A live code shows who is asking and what it would get, and nothing about
;; the person who will approve.
(define code (hash-ref document 'user_code))
(define approve-page (svc:handle-device-get ctx (list (cons "user_code" code))))
(check-equal? (response-code approve-page) 200)
(check-true (string-contains? (html-of approve-page) "phone"))
(check-true (string-contains? (html-of approve-page) "openid email"))
(check-true (string-contains? (html-of approve-page) "批准这台设备"))
(check-false (regexp-match? #px"@example\\.com" (html-of approve-page)))

;; A wrong code is a fixed line, never an echo of what was typed.
(let ([page (svc:handle-device-get ctx (list (cons "user_code" "ZZZZ-ZZZZ")))])
  (check-equal? (response-code page) 200)
  (check-true (string-contains? (html-of page) "代码无效或已过期"))
  (check-false (string-contains? (html-of page) "ZZZZ")))

;; The approval form itself: a wrong password keeps the person on the page.
(define (approve intent #:password [pw password])
  (svc:handle-device-post ctx (list (cons "user_code" code)
                                    (cons "email" "user@example.com")
                                    (cons "password" pw)
                                    (cons "intent" intent))))
(check-true (string-contains? (html-of (approve "approve" #:password "wrong"))
                             "邮箱、密码或验证码不正确"))
(check-eq? (st:device-code-status
            (f:device-lookup-user-code pstore code))
           'pending)

;; A yes ends the flow for the browser; the device is not named.
(define yes (approve "approve"))
(check-equal? (response-code yes) 200)
(check-true (string-contains? (html-of yes) "已批准这台设备"))
(check-false (regexp-match? #px"@example\\.com" (html-of yes)))

;; The device then picks its tokens up on its own poll cadence.
(define polled
  (f:token-exchange! pstore ring issuer "phone" #f
                     `(("grant_type" . ,f:device-code-grant-type)
                       ("device_code" . ,(hash-ref document 'device_code)))
                     #:now (+ (current-seconds) 5)))
(check-pred f:token-success? polled)
(check-equal? (f:token-success-scope polled) "openid email")
;; No offline_access asked, so no refresh half — a device keeps no secret.
(check-false (f:token-success-refresh-token polled))

;; Visiting an already-decided code says so instead of offering a form.
(let ([page (svc:handle-device-get ctx (list (cons "user_code" code)))])
  (check-true (string-contains? (html-of page) "已经处理过")))

;; --- the screen a device report describes ------------------------------

;; A second grant, this time refused through the page, which is how a person
;; who is not the account holder uses it.
(define second-document
  (read-json
   (open-input-string
    (html-of (svc:handle-device-authorization ctx
                                              (list (cons "client_id" "phone"))
                                              #f)))))
(define second-code (hash-ref second-document 'user_code))

;; Typing the code into the form is the same page the link lands on.
(let ([checked (svc:handle-device-post ctx (list (cons "user_code" second-code)
                                                 (cons "intent" "check")))])
  (check-equal? (response-code checked) 200)
  (check-true (string-contains? (html-of checked) "批准这台设备")))

(define refused
  (svc:handle-device-post ctx (list (cons "user_code" second-code)
                                    (cons "intent" "deny"))))
(check-true (string-contains? (html-of refused) "已拒绝这台设备"))
(check-equal? (f:oauth-failure-error
               (f:device-code-poll! pstore ring issuer "phone"
                                    (hash-ref second-document 'device_code)
                                    #:now (+ (current-seconds) 5)))
              "access_denied")


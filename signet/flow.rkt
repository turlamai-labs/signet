#lang racket/base

;; The authorization-code flow (RFC 6749 section 4.1, OIDC Core
;; section 3.1, PKCE RFC 7636): authorize-request validation, the
;; login step, one-time code issuance and redemption, and the userinfo
;; bearer surface. Pure decisions over the store, keyring, and mail
;; seam — HTTP shaping lives in http.rkt, wiring in the service layer.
;; Credentials pass through exactly once: passwords and one-time
;; values are verified and forgotten, and only derived values (code
;; and token hashes) reach the store.

;; The login form round-trips the validated authorize request through
;; the browser as an EdDSA-signed compact JWS (a miniature OIDC Core
;; section 6.1 request object): the POST re-verifies the signature, so
;; a tampered client_id/redirect_uri cannot ride a stolen form. Every
;; field is re-validated against the store at redemption time anyway.

(require racket/contract racket/string racket/list racket/random json)

(require (prefix-in jose: jose)
         (prefix-in store: "store.rkt")
         (prefix-in pw: "password.rkt")
         (prefix-in codes: "codes.rkt")
         (prefix-in mail: "mail.rkt")
         (prefix-in tok: "tokens.rkt"))

(provide
 (contract-out
  [authorization-code-ttl-seconds exact-positive-integer?]
  [access-token-ttl-seconds exact-positive-integer?]
  [auth-request? (-> any/c boolean?)]
  [auth-request-client-id (-> auth-request? string?)]
  [auth-request-redirect-uri (-> auth-request? string?)]
  [auth-request-scope (-> auth-request? string?)]
  [auth-request-nonce (-> auth-request? (or/c string? #f))]
  [auth-request-state (-> auth-request? (or/c string? #f))]
  [auth-request-code-challenge (-> auth-request? string?)]
  [auth-request-method (-> auth-request? string?)]
  [authorize-failure? (-> any/c boolean?)]
  [authorize-failure-error (-> authorize-failure? string?)]
  [authorize-failure-description (-> authorize-failure? string?)]
  [authorize-failure-redirect-uri (-> authorize-failure? (or/c string? #f))]
  [authorize-failure-state (-> authorize-failure? (or/c string? #f))]
  [authorize-request-validate
   (-> store:store? (listof (cons/c string? string?))
       (or/c auth-request? authorize-failure?))]
  [encode-auth-request (-> tok:keyring? auth-request? string?)]
  [decode-auth-request (-> tok:keyring? string? (or/c auth-request? #f))]
  [code-redirect? (-> any/c boolean?)]
  [code-redirect-uri (-> code-redirect? string?)]
  [code-redirect-code (-> code-redirect? string?)]
  [code-redirect-state (-> code-redirect? (or/c string? #f))]
  [login-retry? (-> any/c boolean?)]
  [login-retry-reason (-> login-retry? symbol?)]
  [login!
   (->* (store:store? tok:keyring? string? (or/c string? #f)
                      (or/c string? #f) auth-request?)
        (#:now exact-nonnegative-integer? #:user-agent (or/c string? #f))
        (or/c code-redirect? login-retry?))]
  [request-login-code!
   (->* (store:store? mail:mail-sender? string?)
        (#:now exact-nonnegative-integer? #:send mail:mail-send/c)
        'ok)]
  [request-reset-code!
   (->* (store:store? mail:mail-sender? string?)
        (#:now exact-nonnegative-integer? #:send mail:mail-send/c)
        'ok)]
  [reset-password!
   (->* (store:store? string? string? string?)
        (#:now exact-nonnegative-integer?)
        (or/c 'ok 'unknown 'disabled 'bad-code 'weak-password))]
  [revoke-account-sessions!
   (->* (store:store? exact-nonnegative-integer?) (#:reason string?)
        exact-nonnegative-integer?)]
  [account-link-ttl-seconds exact-positive-integer?]
  [sign-account-link
   (->* (tok:keyring? exact-nonnegative-integer?)
        (#:now exact-nonnegative-integer?)
        string?)]
  [verify-account-link
   (->* (tok:keyring? string?)
        (#:now exact-nonnegative-integer?)
        (or/c exact-nonnegative-integer? #f))]
  [request-account-link!
   (->* (store:store? tok:keyring? mail:mail-sender? string? string?)
        (#:now exact-nonnegative-integer? #:send mail:mail-send/c)
        'ok)]
  [request-signup-code!
   (->* (store:store? mail:mail-sender? string?)
        (#:now exact-nonnegative-integer? #:send mail:mail-send/c)
        'ok)]
  [register!
   (->* (store:store? string? string? string?)
        (#:now exact-nonnegative-integer?)
        (or/c 'ok 'unknown 'disabled 'exists 'bad-code 'weak-password))]
  [logout-redirect? (-> any/c boolean?)]
  [logout-redirect-uri (-> logout-redirect? (or/c string? #f))]
  [logout-redirect-state (-> logout-redirect? (or/c string? #f))]
  [logout-failure? (-> any/c boolean?)]
  [logout-failure-error (-> logout-failure? string?)]
  [logout-failure-description (-> logout-failure? string?)]
  [end-session!
   (-> store:store? tok:keyring? (listof (cons/c string? string?))
       (or/c logout-redirect? logout-failure?))]
  [token-success? (-> any/c boolean?)]
  [token-success-id-token (-> token-success? (or/c string? #f))]
  [token-success-access-token (-> token-success? string?)]
  [token-success-expires-in (-> token-success? exact-positive-integer?)]
  [token-success-scope (-> token-success? string?)]
  [token-success-refresh-token (-> token-success? (or/c string? #f))]
  [refresh-token-ttl-seconds exact-positive-integer?]
  [oauth-failure? (-> any/c boolean?)]
  [oauth-failure-status (-> oauth-failure? exact-nonnegative-integer?)]
  [oauth-failure-error (-> oauth-failure? string?)]
  [oauth-failure-description (-> oauth-failure? string?)]
  [token-exchange!
   (->* (store:store? tok:keyring? string? string?
                      (or/c string? #f)
                      (listof (cons/c string? string?)))
        (#:now exact-nonnegative-integer?)
        (or/c token-success? oauth-failure?))]
  [device-grant? (-> any/c boolean?)]
  [device-grant-device-code (-> device-grant? string?)]
  [device-grant-user-code (-> device-grant? string?)]
  [device-grant-expires-in (-> device-grant? exact-positive-integer?)]
  [device-grant-interval (-> device-grant? exact-positive-integer?)]
  [device-code-ttl-seconds exact-positive-integer?]
  [device-code-grant-type string?]
  [device-authorize!
   (->* (store:store? string? (or/c string? #f))
        (#:now exact-nonnegative-integer?)
        (or/c device-grant? oauth-failure?))]
  [device-lookup-user-code
   (->* (store:store? string?) (#:now exact-nonnegative-integer?)
        (or/c store:device-code? #f))]
  [device-approve!
   (->* (store:store? string? string? (or/c string? #f) (or/c string? #f))
        (#:approve? boolean? #:now exact-nonnegative-integer?)
        symbol?)]
  [device-code-poll!
   (->* (store:store? tok:keyring? string? string? string?)
        (#:now exact-nonnegative-integer?)
        (or/c token-success? oauth-failure?))]
  [userinfo
   (->* (store:store? string?)
        (#:now exact-nonnegative-integer?)
        (or/c hash? #f))]
  [introspect
   (->* (store:store? string? (or/c string? #f) string?)
        (#:now exact-nonnegative-integer?)
        (or/c hash? oauth-failure?))]
  [revoke!
   (-> store:store? string? (or/c string? #f) string?
       (or/c 'ok oauth-failure?))]))

;; RFC 6749 section 4.1.3 keeps authorization codes short-lived; the
;; code exists for one browser redirect, not for people.
(define authorization-code-ttl-seconds 300)
(define access-token-ttl-seconds 3600)
;; A refresh token is the long-lived half of a session: thirty days is one
;; billing cycle of "stay signed in". Rotation resets the window per token,
;; and a chain lives as long as something keeps using it.
(define refresh-token-ttl-seconds (* 30 24 3600))

(struct auth-request (client-id redirect-uri scope nonce state
                                code-challenge method) #:transparent)
(struct authorize-failure (error description redirect-uri state)
  #:transparent)
(struct code-redirect (uri code state) #:transparent)
;; Reasons never distinguish unknown email from wrong password: no
;; account enumeration through the login form.
(struct login-retry (reason) #:transparent)
(struct token-success (id-token access-token expires-in scope refresh-token)
  #:transparent)
(struct oauth-failure (status error description) #:transparent)

;; --- helpers ----------------------------------------------------------

(define (param-ref params key)
  (define hit (assoc key params string=?))
  (and hit (cdr hit)))

(define (non-empty-string? s) (and (string? s) (positive? (string-length s))))

;; RFC 3986 unreserved, the verifier/challenge alphabet (43-128 for
;; verifiers per RFC 7636 section 4.1; challenges are the same shape).
(define verifier-pattern #px"^[A-Za-z0-9._~-]{43,128}$")

(define (valid-challenge? s)
  (and (string? s) (regexp-match? verifier-pattern s)))

(define (scope-has-openid? scope)
  (and (member "openid" (string-split scope " ") string=?) #t))

;; The scopes this issuer actually honours. Anything else is refused at the
;; authorize endpoint instead of being stored and silently ignored: a client
;; that asks for `profile` must learn now that no profile claims exist, not
;; discover it from a token that is missing them.
(define supported-scopes '("openid" "email" "offline_access"))

(define (scope-items scope)
  (if (or (not (string? scope)) (string=? scope ""))
      '()
      (string-split scope " ")))

(define (scope-supported? scope)
  (andmap (lambda (item) (and (member item supported-scopes) #t))
          (scope-items scope)))

;; RFC 6749 section 6: a refresh request may narrow, never widen, the grant.
(define (scope-subset? requested granted)
  (andmap (lambda (item) (and (member item (scope-items granted)) #t))
          (scope-items requested)))

;; --- authorize-request validation -------------------------------------

(define (authorize-request-validate st params)
  (define (redirect-failure error description)
    (authorize-failure error description
                       (param-ref params "redirect_uri")
                       (param-ref params "state")))
  (define client-id (param-ref params "client_id"))
  (define client (and client-id (store:store-client-lookup st client-id)))
  (cond
    ;; No trusted redirect destination exists yet: the failure renders
    ;; as an error page, never as a redirect (RFC 6749 4.1.2.1).
    [(not (non-empty-string? client-id))
     (authorize-failure "invalid_request" "client_id is required" #f #f)]
    [(not client)
     (authorize-failure "invalid_request" "unknown client" #f #f)]
    [(not (let ([uri (param-ref params "redirect_uri")])
            (and uri (member uri (store:client-redirect-uris client)
                             string=?))))
     (authorize-failure
      "invalid_request" "redirect_uri missing or not registered" #f #f)]
    [(not (string=? (or (param-ref params "response_type") "") "code"))
     (redirect-failure "unsupported_response_type"
                       "only response_type=code is supported")]
    [(not (scope-has-openid? (or (param-ref params "scope") "")))
     (redirect-failure "invalid_scope" "scope must include openid")]
    [(not (scope-supported? (param-ref params "scope")))
     (redirect-failure "invalid_scope"
                       "unsupported scope requested")]
    [else
     (define challenge (param-ref params "code_challenge"))
     (define method (param-ref params "code_challenge_method"))
     (define public-client? (not (store:client-secret-hash client)))
     (cond
       [(and public-client? (not (valid-challenge? challenge)))
        (redirect-failure
         "invalid_request" "public clients must send an S256 code_challenge")]
       [(and challenge (not (valid-challenge? challenge)))
        (redirect-failure "invalid_request" "malformed code_challenge")]
       ;; RFC 7636 defaults the method to plain; we never accept it.
       [(and challenge (not (string=? (or method "plain") "S256")))
        (redirect-failure
         "invalid_request" "code_challenge_method must be S256")]
       [else
        (auth-request client-id
                      (param-ref params "redirect_uri")
                      (or (param-ref params "scope") "openid")
                      (param-ref params "nonce")
                      (param-ref params "state")
                      (or challenge "")
                      (if challenge "S256" ""))])]))

;; --- signed request round trip ----------------------------------------

;; Canonical JSON of the validated request, signed EdDSA by the ring's
;; signing key. typ marks the kind for future readers.
(define (encode-auth-request ring ar)
  (jose:jws-sign
   (string->bytes/utf-8
    (jsexpr->string
     (hasheq 'client_id (auth-request-client-id ar)
             'redirect_uri (auth-request-redirect-uri ar)
             'scope (auth-request-scope ar)
             'nonce (or (auth-request-nonce ar) "")
             'state (or (auth-request-state ar) "")
             'code_challenge (auth-request-code-challenge ar)
             'code_challenge_method (auth-request-method ar))))
   (hasheq 'typ "authreq")
   (tok:signet-key-private (tok:keyring-signing-key ring))
   #:alg 'EdDSA))

;; Signature first, shape second: a payload that verifies but does not
;; decode to a plausible request is simply rejected.
(define (decode-auth-request ring s)
  (define payload (tok:keyring-verify ring s))
  (define fields
    (and payload
         (with-handlers ([exn:fail? (lambda (e) #f)])
           (string->jsexpr (bytes->string/utf-8 payload)))))
  (define (field name)
    (define v (hash-ref fields (string->symbol name) #f))
    (and (string? v) v))
  (and (hash? fields)
       (field "client_id")
       (field "redirect_uri")
       (auth-request (field "client_id")
                     (field "redirect_uri")
                     (or (field "scope") "openid")
                     (let ([n (field "nonce")]) (and (non-empty-string? n) n))
                     (let ([s (field "state")]) (and (non-empty-string? s) s))
                     (or (field "code_challenge") "")
                     (or (field "code_challenge_method") ""))))

;; --- login ------------------------------------------------------------

;; Five bad attempts per email per fifteen minutes; success resets the
;; window (counting only failures keeps honest users honest).
(define login-attempt-limit 5)
(define login-window-seconds 900)

(define (login! st ring email password otp ar
                #:now [now (current-seconds)]
                #:user-agent [user-agent #f])
  (define-values (account reason key)
    (credential-attempt st email password otp #:now now))
  (cond
    [(not account) (login-retry reason)]
    [else (succeed-login st ring account ar now key user-agent)]))

;; One credential decision, shared by the authorize form and the device
;; approval page: same throttle window, same audit vocabulary, same
;; verified-email upgrade when the proof is a mailbox code. Returns the
;; account (or #f), the retry reason, and the throttle key the success
;; path has to reset.
(define (credential-attempt st email password otp #:now now)
  (define key (format "login:~a" (string-downcase (string-trim (or email "")))))
  (define attempts (store:store-throttle-hit! st key login-window-seconds
                                              login-attempt-limit))
  (cond
    [(> attempts login-attempt-limit)
     (store:store-audit-add! st "login-throttled" #f key)
     (values #f 'throttled key)]
    [else
     (define account (store:store-account-by-email st (or email "")))
     (cond
       ;; Same answer shape for unknown email, wrong password, and
       ;; disabled accounts.
       [(not account) (fail-login st #f key) (values #f 'bad-credentials key)]
       [(store:account-disabled? account)
        (fail-login st account key) (values #f 'bad-credentials key)]
       [(non-empty-string? password)
        (if (and (store:account-password-hash account)
                 (pw:verify-password password
                                     (store:account-password-hash account)))
            (values account #f key)
            (begin (fail-login st account key) (values #f 'bad-credentials key)))]
       [(non-empty-string? otp)
        (if (codes:check-code! st (store:account-id account) "login" otp
                               #:now now)
            (begin
              ;; A live code from the mailbox is proof of possession.
              (store:store-account-set-email-verified!
               st (store:account-id account))
              (values account #f key))
            (begin (fail-login st account key) (values #f 'bad-credentials key)))]
       [else (values #f 'no-credentials key)])]))

(define (fail-login st account key)
  (store:store-audit-add! st "login-fail"
                          (and account (store:account-id account)) key)
  (login-retry 'bad-credentials))

(define (succeed-login st ring account ar now key user-agent)
  (store:store-throttle-reset! st key)
  (store:store-audit-add! st "login-ok" (store:account-id account)
                          (auth-request-client-id ar))
  (store:store-login-event-add! st (store:account-id account)
                                user-agent (auth-request-client-id ar))
  (issue-authorization-code! st (store:account-id account) ar
                             #:auth-time now
                             #:now now))

;; 256 bits from the OS CSPRNG; only sha256(code || client_id) rests.
(define (issue-authorization-code! st account-id ar #:auth-time auth-time
                                   #:now now)
  (define code
    (jose:base64url-encode (crypto-random-bytes 32)))
  (store:store-auth-code-add!
   st account-id
   (auth-request-client-id ar)
   (auth-request-redirect-uri ar)
   (auth-request-scope ar)
   (auth-request-nonce ar)
   (auth-request-code-challenge ar)
   (auth-request-method ar)
   auth-time
   (+ now authorization-code-ttl-seconds)
   (codes:sha256-hex (string-append code (auth-request-client-id ar))))
  (code-redirect (auth-request-redirect-uri ar) code
                 (auth-request-state ar)))

;; --- one-time login code delivery -------------------------------------

;; Never enumerates: 'ok for every email; mail only leaves for an
;; existing, enabled account.
(define (request-login-code! st sender email
                             #:now [now (current-seconds)]
                             #:send [send mail:default-send])
  (define account (store:store-account-by-email st (or email "")))
  (when (and account (not (store:account-disabled? account)))
    (codes:issue-code!
     st (store:account-id account) "login"
     (lambda (code)
       (mail:send-code-email
        sender (store:account-email account)
        "登录验证码"
        (string-append
         "您的登录验证码是 " code "，5 分钟内有效。\n\n"
         "如非本人操作，请忽略本邮件。")
        #:send send)
      ;; issue-code! takes one mailer callback; the real send already
      ;; happened inside send-code-email's seam above.
      (void))
     #:now now))
  'ok)

;; --- password reset (self-service) ------------------------------------

;; Same non-enumerating shape as the login code: 'ok for every address.
;; The mail carries the code, so possession of the mailbox is the only
;; thing that can move a reset forward.
(define (request-reset-code! st sender email
                             #:now [now (current-seconds)]
                             #:send [send mail:default-send])
  (define account (store:store-account-by-email st (or email "")))
  (when (and account (not (store:account-disabled? account)))
    (codes:issue-code!
     st (store:account-id account) "reset"
     (lambda (code)
       (mail:send-code-email
        sender (store:account-email account)
        "重置密码验证码"
        (string-append
         "您的密码重置验证码是 " code "，5 分钟内有效。\n\n"
         "如非本人操作，请忽略本邮件：没有验证码，密码不会被修改。")
        #:send send)
       (void))
     #:now now))
  'ok)

;; A live "reset" code is mailbox proof, and the new hash goes through the
;; same policy as every other path. Disabled accounts cannot reset — an
;; admin's decision must not be undoable from the reset form.
(define (reset-password! st email code new-password
                         #:now [now (current-seconds)])
  (define account (store:store-account-by-email st (or email "")))
  (cond
    [(not account) 'unknown]
    [(store:account-disabled? account) 'disabled]
    [(not (pw:password-acceptable? (or new-password ""))) 'weak-password]
    [(not (non-empty-string? (or code ""))) 'bad-code]
    [(not (codes:check-code! st (store:account-id account) "reset" code
                             #:now now))
     'bad-code]
    [else
     (store:store-account-set-password-hash!
      st (store:account-id account)
      (pw:password-hash-encode (pw:hash-password new-password)))
     (store:store-account-set-email-verified! st (store:account-id account))
     ;; The old password's sessions die with it.
     (revoke-account-sessions! st (store:account-id account)
                               #:reason "password-reset")
     'ok]))

;; "Sign out everywhere": drop every bearer token of the account now.
;; Already-issued ID tokens keep their five-minute life, which is the
;; accepted cost of stateless tokens.
(define (revoke-account-sessions! st account-id #:reason [reason "self-service"])
  (define dropped (store:store-account-tokens-revoke! st account-id))
  (store:store-audit-add! st "sessions-revoked" account-id reason)
  dropped)

;; --- signed links to the account page --------------------------------

;; The account page has no login of its own: a mailed link carrying a
;; short-lived EdDSA assertion is the whole credential. Fifteen minutes is
;; one mail round-trip, not a session.
(define account-link-ttl-seconds 900)

(define (sign-account-link ring account-id #:now [now (current-seconds)])
  (define key (tok:keyring-signing-key ring))
  (jose:jws-sign
   (string->bytes/utf-8
    (jsexpr->string (hasheq 'kind "account"
                            'sub account-id
                            'exp (+ now account-link-ttl-seconds))))
   (hasheq 'kid (tok:signet-key-kid key) 'typ "account-link")
   (tok:signet-key-private key)
   #:alg 'EdDSA))

(define (verify-account-link ring s #:now [now (current-seconds)])
  (define payload (and (non-empty-string? s) (tok:keyring-verify ring s)))
  (define claims
    (and payload
         (with-handlers ([exn:fail? (lambda (e) #f)])
           (define v (string->jsexpr (bytes->string/utf-8 payload)))
           (and (hash? v) v))))
  (define sub (and claims (hash-ref claims 'sub #f)))
  (define exp (and claims (hash-ref claims 'exp #f)))
  (and (equal? (and claims (hash-ref claims 'kind #f)) "account")
       (exact-nonnegative-integer? sub)
       (exact-nonnegative-integer? exp)
       (> exp now)
       sub))

;; Mailed to the account's own address; unknown addresses get the same
;; 'ok and no mail.
(define (request-account-link! st ring sender issuer email
                               #:now [now (current-seconds)]
                               #:send [send mail:default-send])
  (define account (store:store-account-by-email st (or email "")))
  (when (and account (not (store:account-disabled? account)))
    (define link
      (string-append issuer "/account?t="
                     (sign-account-link ring (store:account-id account)
                                        #:now now)))
    (mail:send-code-email
     sender (store:account-email account)
     "账户登录设备与密码"
     (string-append
      "打开下面的链接可以查看最近的登录设备，并把所有设备退出登录：\n\n"
      link "\n\n链接 15 分钟内有效。密码修改请在登录页使用「忘记密码」。\n\n"
      "如非本人操作，请忽略本邮件。")
     #:send send))
  'ok)

;; --- client authentication --------------------------------------------

;; One place decides whether a caller is a client, so the token, introspect
;; and revoke endpoints cannot drift apart on what "authenticated" means.
;; Returns 'no-client-id, 'unknown, 'bad-secret or the client record.
(define (client-authenticate st client-id client-secret)
  (cond
    [(not (non-empty-string? client-id)) 'no-client-id]
    [else
     (define client (store:store-client-lookup st client-id))
     (cond
       [(not client) 'unknown]
       [(and (store:client-secret-hash client)
             (not (and client-secret
                       (string=? (codes:sha256-hex client-secret)
                                 (store:client-secret-hash client)))))
        'bad-secret]
       [else client])]))

;; --- token exchange ---------------------------------------------------

;; Four grants share the door: authorization_code (RFC 6749 4.1.3),
;; refresh_token (section 6), client_credentials (section 4.4) and the
;; device_code grant (RFC 8628 3.4). Each one binds the presented
;; credential to the authenticated client before anything else is believed.
(define device-code-grant-type
  "urn:ietf:params:oauth:grant-type:device_code")

(define (token-exchange! st ring issuer client-id client-secret params
                         #:now [now (current-seconds)])
  (define (failure status error description)
    (oauth-failure status error description))
  (define grant (or (param-ref params "grant_type") ""))
  (cond
    [(not (member grant (list "authorization_code" "refresh_token"
                              "client_credentials" device-code-grant-type)))
     (failure 400 "unsupported_grant_type"
              "supported grant types: authorization_code, refresh_token, client_credentials, urn:ietf:params:oauth:grant-type:device_code")]
    [else
     (define client (client-authenticate st client-id client-secret))
     (cond
       [(eq? client 'no-client-id)
        (failure 401 "invalid_client" "client authentication required")]
       [(eq? client 'unknown)
        (store:store-audit-add! st "token-unknown-client" #f client-id)
        (failure 401 "invalid_client" "unknown client")]
       [(eq? client 'bad-secret)
        (store:store-audit-add! st "token-bad-client-auth" #f client-id)
        (failure 401 "invalid_client" "client authentication failed")]
       [(string=? grant "client_credentials")
        (redeem-client-credentials st client params #:now now #:failure failure)]
       [(string=? grant device-code-grant-type)
        (device-code-poll! st ring issuer client-id
                           (param-ref params "device_code") #:now now)]
       [(string=? grant "refresh_token")
        (redeem-refresh-token st ring issuer client client-id params
                              #:now now #:failure failure)]
       [else
        (redeem-code st ring issuer client params
                     #:confidential? (and (store:client-secret-hash client) #t)
                     #:now now
                     #:failure failure)])]))

;; RFC 6749 section 4.4: no resource owner, so no refresh token and no ID
;; token — the client is asking on its own behalf. Two bounds hold the
;; grant: the client must be confidential (a public client cannot keep a
;; secret, so it cannot be trusted to speak for itself), and the requested
;; scope must sit inside the allowlist an operator registered for it. That
;; second bound is what stops a machine caller from minting itself
;; `offline_access` or a scope another product reserved.
(define (redeem-client-credentials st client params #:now now #:failure failure)
  (define client-id (store:client-id client))
  (define requested (param-ref params "scope"))
  (define allowed (string-split (store:client-scope client) " "))
  (define (inside? s) (and (member s allowed) #t))
  (cond
    [(not (store:client-secret-hash client))
     (store:store-audit-add! st "token-client-credentials-public" #f client-id)
     (failure 401 "invalid_client"
              "client_credentials requires a confidential client")]
    [else
     (define asked (if (non-empty-string? requested)
                       (string-split requested " ")
                       allowed))
     (define unknown
       (for/list ([s (in-list asked)] #:unless (inside? s)) s))
     (cond
       [(pair? unknown)
        (store:store-audit-add! st "token-client-credentials-scope" #f client-id)
        (failure 400 "invalid_scope"
                 "requested scope exceeds what this client may ask for")]
       [else
        (define scope (string-join asked " "))
        (define access-token
          (issue-access-token st #f client-id scope now))
        (store:store-audit-add! st "token-client-credentials" #f client-id)
        ;; No refresh half: a machine can simply ask again, and a
        ;; long-lived credential with nobody to sign it out is a liability.
        (token-success #f access-token access-token-ttl-seconds scope #f)])]))

;; A refresh token rotates on every use: the old value dies with the
;; request that spent it and the response carries its successor. A spent
;; value coming back is not a retry, it is a second party holding a copy —
;; so the whole family dies and the RP is told to send the user back
;; through login.
(define (redeem-refresh-token st ring issuer client client-id params
                              #:now now
                              #:failure failure)
  (define presented (param-ref params "refresh_token"))
  (define token-hash
    (and (non-empty-string? presented) (codes:sha256-hex presented)))
  (define row (and token-hash (store:store-refresh-token-lookup st token-hash now)))
  (define (burn! reason)
    (store:store-refresh-token-revoke-family!
     st (store:refresh-token-family-id row))
    (store:store-audit-add! st reason (store:refresh-token-account-id row)
                            client-id)
    (failure 400 "invalid_grant" "the refresh token was already used; the session is revoked"))
  (cond
    [(not token-hash)
     (failure 400 "invalid_request" "refresh_token is required")]
    [(not row)
     (store:store-audit-add! st "refresh-unknown" #f client-id)
     (failure 400 "invalid_grant" "unknown refresh token")]
    [(not (string=? (store:refresh-token-client-id row) client-id))
     (store:store-audit-add! st "refresh-wrong-client" #f client-id)
     (failure 400 "invalid_grant" "the refresh token was issued to another client")]
    [(store:refresh-token-revoked? row) (burn! "refresh-reuse")]
    [(<= (store:refresh-token-expires-at row) now)
     (store:store-audit-add! st "refresh-expired" #f client-id)
     (failure 400 "invalid_grant" "the refresh token expired")]
    [else
     (define requested (param-ref params "scope"))
     (cond
       [(and (non-empty-string? requested)
             (not (scope-subset? requested (store:refresh-token-scope row))))
        (store:store-audit-add! st "refresh-scope-widen" #f client-id)
        (failure 400 "invalid_scope"
                 "the requested scope exceeds the original grant")]
       [else
        (define account-id (store:refresh-token-account-id row))
        (define account (store:store-account-by-id st account-id))
        (cond
          [(not account)
           (store:store-refresh-token-revoke-family!
            st (store:refresh-token-family-id row))
           (failure 400 "invalid_grant" "the account no longer exists")]
          [(store:account-disabled? account)
           (store:store-refresh-token-revoke-family!
            st (store:refresh-token-family-id row))
           (store:store-audit-add! st "refresh-disabled-account" account-id
                                   client-id)
           (failure 400 "invalid_grant" "the account is disabled")]
          ;; Lost the race against a concurrent refresh: the loser is
          ;; indistinguishable from a replay and is treated as one.
          [(not (store:store-refresh-token-consume! st token-hash now))
           (burn! "refresh-reuse")]
          [else
           (define scope (or (and (non-empty-string? requested) requested)
                             (store:refresh-token-scope row)))
           (define successor
             (issue-refresh-token st client-id account-id scope
                                  (store:refresh-token-family-id row) now))
           (store:store-refresh-token-link! st token-hash
                                            (codes:sha256-hex successor))
           (define access-token
             (issue-access-token st account-id client-id scope now))
           (store:store-audit-add! st "refresh-rotated" account-id client-id)
           (token-success #f access-token access-token-ttl-seconds scope
                          successor)])])]))

;; Redeem, then bind every check to the stored row: client, redirect,
;; and (for public clients) PKCE. A code that fails any check is
;; already spent — replay is indistinguishable from theft.
(define (redeem-code st ring issuer client params
                     #:confidential? confidential?
                     #:now now
                     #:failure failure)
  (define client-id (store:client-id client))
  (define code (param-ref params "code"))
  (define verifier (param-ref params "code_verifier"))
  (define redirect-uri (param-ref params "redirect_uri"))
  (cond
    [(not (non-empty-string? code))
     (failure 400 "invalid_request" "code is required")]
    [(not (non-empty-string? redirect-uri))
     (failure 400 "invalid_request" "redirect_uri is required")]
    [(and (not confidential?) (not (non-empty-string? verifier)))
     (failure 400 "invalid_request"
              "public clients must send a code_verifier")]
    [(and verifier (not (regexp-match? verifier-pattern verifier)))
     (failure 400 "invalid_request" "malformed code_verifier")]
    [else
     (define row
       (store:store-auth-code-consume!
        st (codes:sha256-hex (string-append code client-id)) client-id now))
     (cond
       [(not row)
        (store:store-audit-add! st "token-bad-code" #f client-id)
        (failure 400 "invalid_grant"
                 "code unknown, expired, already used, or wrong client")]
       [(not (string=? redirect-uri (store:auth-code-redirect-uri row)))
        (store:store-audit-add! st "token-redirect-mismatch" #f client-id)
        (failure 400 "invalid_grant" "redirect_uri does not match")]
       [(not (pkce-matches? verifier row))
        (store:store-audit-add! st "token-pkce-fail" #f client-id)
        (failure 400 "invalid_grant" "code_verifier does not match")]
       ;; Account deleted between issuance and redemption: the code
       ;; burns, no tokens leave.
       [(not (store:store-account-by-id st (store:auth-code-account-id row)))
        (store:store-audit-add! st "token-gone-account" #f client-id)
        (failure 400 "invalid_grant" "account no longer exists")]
       [else (issue-tokens st ring issuer client-id row now)])]))

;; S256: base64url(sha256(verifier)), unpadded, equals the challenge
;; (RFC 7636 section 4.6). Confidential clients may skip PKCE only if
;; they registered no challenge.
(define (pkce-matches? verifier row)
  (define challenge (store:auth-code-challenge row))
  (or (string=? challenge "")
      (and (non-empty-string? verifier)
           (string=? (jose:base64url-encode
                      (jose:sha256 (string->bytes/utf-8 verifier)))
                     challenge))))

(define (issue-access-token st account-id client-id scope now)
  (define access-token
    (jose:base64url-encode (crypto-random-bytes 32)))
  (store:store-access-token-add!
   st (codes:sha256-hex access-token) account-id client-id scope
   (+ now access-token-ttl-seconds))
  access-token)

;; Returns the raw refresh token; only its hash reaches the store. The
;; family id is carried in, so a rotation stays inside one chain.
(define (issue-refresh-token st client-id account-id scope family-id now)
  (define refresh-token
    (jose:base64url-encode (crypto-random-bytes 32)))
  (store:store-refresh-token-add!
   st (codes:sha256-hex refresh-token) family-id account-id client-id scope
   (+ now refresh-token-ttl-seconds))
  refresh-token)

(define (new-family-id)
  (jose:base64url-encode (crypto-random-bytes 16)))

(define (issue-tokens st ring issuer client-id row now)
  (define account-id (store:auth-code-account-id row))
  (define account (store:store-account-by-id st account-id))
  (define scope (store:auth-code-scope row))
  (define access-token (issue-access-token st account-id client-id scope now))
  (define extra
    (hasheq 'azp client-id
            'auth_time (store:auth-code-auth-time row)
            'email (store:account-email account)
            'email_verified (store:account-email-verified? account)))
  (define nonce (store:auth-code-nonce row))
  (define id-token
    (tok:issue-id-token
     ring issuer
     (number->string account-id)
     client-id
     #:extra-claims (if nonce (hash-set extra 'nonce nonce) extra)
     #:now now))
  ;; A long-lived session has to be asked for: `offline_access` is the
  ;; OIDC signal that the RP intends to keep working while nobody is
  ;; looking, and the account page's "sign out everywhere" finds these
  ;; through the account id either way.
  (define refresh-token
    (and (member "offline_access" (scope-items scope))
         (issue-refresh-token st client-id account-id scope
                              (new-family-id) now)))
  (store:store-audit-add! st "token-issued" account-id client-id)
  (token-success id-token access-token access-token-ttl-seconds scope
                 refresh-token))

;; --- device authorization (RFC 8628) ----------------------------------

;; A device with no browser asks for a grant, shows a short code, and polls
;; until a person approves it elsewhere. Lifetime is minutes: the person is
;; standing next to the device, not signing up for something new.
(define device-code-ttl-seconds 600)
;; RFC 8628 section 3.5: the poll interval is a floor, not a schedule, and
;; a client that ignores it is told to slow down rather than hammered back.
(define device-poll-interval-seconds 5)
(define device-slow-down-step-seconds 5)
;; Section 6.1: a 20-character alphabet with no vowels (so no code spells a
;; word) and no characters that read alike at small sizes.
(define device-user-code-alphabet "BCDFGHJKLMNPQRSTVWXZ")
(define device-user-code-length 8)

(struct device-grant (device-code user-code expires-in interval)
  #:transparent)

;; The user code is typed by hand, so it is compared in one canonical form:
;; upper case, hyphens and spaces dropped.
(define (device-user-code-normalize code)
  (list->string
   (for/list ([c (in-string (string-upcase (or code "")))]
              #:unless (or (char=? c #\-) (char=? c #\space)))
     c)))

(define (device-user-code-hash code)
  (codes:sha256-hex
   (string-append "user:" (device-user-code-normalize code))))

(define (fresh-user-code)
  (define raw
    (apply string-append
           (for/list ([i (in-range device-user-code-length)])
             (string (string-ref device-user-code-alphabet
                                 (random (string-length device-user-code-alphabet)))))))
  (string-append (substring raw 0 4) "-" (substring raw 4 8)))

;; RFC 8628 section 3.1: the client identifies itself but cannot keep a
;; secret on a device nobody trusts yet, so this endpoint asks only which
;; registered client is calling. Scope, when given, has to sit inside the
;; allowlist an operator registered — otherwise a device could ask for a
;; product's scopes by guessing.
(define (device-authorize! st client-id requested-scope
                           #:now [now (current-seconds)])
  (define client (store:store-client-lookup st client-id))
  (define allowed
    (and client (string-split (store:client-scope client) " ")))
  (define asked
    (if (non-empty-string? requested-scope)
        (string-split requested-scope " ")
        allowed))
  (cond
    [(not client)
     (store:store-audit-add! st "device-unknown-client" #f client-id)
     (oauth-failure 400 "invalid_client" "unknown client")]
    [(for/or ([s (in-list asked)] #:unless (and (member s allowed) #t)) #t)
     (store:store-audit-add! st "device-scope" #f client-id)
     (oauth-failure 400 "invalid_scope"
                    "requested scope exceeds what this client may ask for")]
    [else
     (define scope (string-join asked " "))
     (define device-code (jose:base64url-encode (crypto-random-bytes 32)))
     (define user-code (fresh-user-code))
     (store:store-device-code-add!
      st (codes:sha256-hex device-code) (device-user-code-hash user-code)
      client-id scope device-poll-interval-seconds now
      (+ now device-code-ttl-seconds))
     (store:store-audit-add! st "device-requested" #f client-id)
     (device-grant device-code user-code device-code-ttl-seconds
                   device-poll-interval-seconds)]))

;; The verification screen: does this typed code name a live grant?
(define (device-lookup-user-code st user-code #:now [now (current-seconds)])
  (define row (and (non-empty-string? (device-user-code-normalize user-code))
                   (store:store-device-code-by-user-code
                    st (device-user-code-hash user-code))))
  (cond
    [(not row) #f]
    [(<= (store:device-code-expires-at row) now) #f]
    [else row]))

;; Approving is a login: the person proves the account, then says yes to
;; this client. Denying is recorded just as plainly — a device that was
;; refused must not be able to be approved later by replay.
(define (device-approve! st user-code email password otp
                         #:approve? [approve? #t]
                         #:now [now (current-seconds)])
  (define row (device-lookup-user-code st user-code #:now now))
  (cond
    [(not row) 'unknown-code]
    ;; A grant that was already approved, denied or spent is closed: saying
    ;; so keeps a second visit from looking like a fresh decision, and stops
    ;; a denial from being talked out of by replay.
    [(not (eq? (store:device-code-status row) 'pending))
     (store:store-audit-add! st "device-approve-closed" #f
                             (store:device-code-client-id row))
     'closed]
    [(not approve?)
     (store:store-device-code-deny! st (store:device-code-hash row) now)
     (store:store-audit-add! st "device-denied" #f
                             (store:device-code-client-id row))
     'denied]
    [else
     (define-values (account reason key)
       (credential-attempt st email password otp #:now now))
     (cond
       [(not account) reason]
       [else
        (define updated?
          (store:store-device-code-approve!
           st (store:device-code-hash row) (store:account-id account) now))
        (cond
          [(zero? updated?) 'expired]
          [else
           (store:store-throttle-reset! st key)
           (store:store-audit-add! st "device-approved"
                                   (store:account-id account)
                                   (store:device-code-client-id row))
           (store:store-login-event-add! st (store:account-id account) #f
                                         (store:device-code-client-id row))
           'approved])])]))

;; Polling: the device presents its own code, and the answer is the RFC's
;; four states. `slow_down` also raises the stored interval by five
;; seconds, so the next poll of a badly written client is judged against
;; the interval it was actually told.
(define (device-code-poll! st ring issuer client-id device-code
                           #:now [now (current-seconds)])
  (define (failure error description)
    (oauth-failure 400 error description))
  (define hash (and (non-empty-string? device-code)
                    (codes:sha256-hex device-code)))
  (define row (and hash (store:store-device-code-lookup st hash)))
  (cond
    [(not row)
     (store:store-audit-add! st "token-bad-device-code" #f client-id)
     (failure "invalid_grant" "unknown device code")]
    [(not (string=? (store:device-code-client-id row) client-id))
     (store:store-audit-add! st "token-device-wrong-client" #f client-id)
     (failure "invalid_grant" "the device code was issued to another client")]
    [(<= (store:device-code-expires-at row) now)
     (store:store-audit-add! st "device-expired" #f client-id)
     (failure "expired_token" "the device code expired")]
    [(eq? (store:device-code-status row) 'denied)
     (failure "access_denied" "the user denied the request")]
    [(eq? (store:device-code-status row) 'consumed)
     (store:store-audit-add! st "device-replay" #f client-id)
     (failure "invalid_grant" "the device code was already used")]
    [else
     (define last (store:device-code-last-poll-at row))
     (cond
       [(and last (< (- now last) (store:device-code-interval row)))
        (store:store-device-code-slow-down! st hash now
                                           device-slow-down-step-seconds)
        (failure "slow_down" "polling faster than the interval allows")]
       [else
        (store:store-device-code-touch! st hash now)
        (cond
          [(eq? (store:device-code-status row) 'pending)
           (failure "authorization_pending" "the user has not approved yet")]
          [else
           ;; Only one poll can move approved -> consumed.
           (define claimed (store:store-device-code-consume! st hash now))
           (cond
             [(not claimed)
              (store:store-audit-add! st "device-replay" #f client-id)
              (failure "invalid_grant" "the device code was already used")]
             [else
              (issue-device-tokens st ring issuer client-id claimed now)])])])]))

(define (issue-device-tokens st ring issuer client-id row now)
  (define account-id (store:device-code-account-id row))
  (define account (store:store-account-by-id st account-id))
  (define scope (store:device-code-scope row))
  (cond
    [(not account)
     (store:store-audit-add! st "token-gone-account" #f client-id)
     (oauth-failure 400 "invalid_grant" "account no longer exists")]
    [else
     (define access-token (issue-access-token st account-id client-id scope now))
     (define id-token
       (and (scope-has-openid? scope)
            (tok:issue-id-token
             ring issuer (number->string account-id) client-id
             #:extra-claims (hasheq 'azp client-id
                                    'auth_time now
                                    'email (store:account-email account)
                                    'email_verified
                                    (store:account-email-verified? account))
             #:now now)))
     (define refresh-token
       (and (member "offline_access" (scope-items scope))
            (issue-refresh-token st client-id account-id scope
                                 (new-family-id) now)))
     (store:store-audit-add! st "token-issued-device" account-id client-id)
     (token-success id-token access-token access-token-ttl-seconds scope
                    refresh-token)]))

;; --- introspection and revocation (RFC 7662, RFC 7009) ----------------
;; Only a confidential client may look at a token, and only at the tokens it
;; was issued. A resource server that needs to validate bearer tokens is a
;; client of its own; keeping the answer scoped to the issuer means a leaked
;; client secret cannot inventory another product's sessions.
(define (introspect st client-id client-secret token #:now [now (current-seconds)])
  (define client (client-authenticate st client-id client-secret))
  (cond
    [(eq? client 'no-client-id)
     (oauth-failure 401 "invalid_client" "client authentication required")]
    [(or (eq? client 'unknown) (eq? client 'bad-secret))
     (oauth-failure 401 "invalid_client" "client authentication failed")]
    [(not (store:client-secret-hash client))
     (oauth-failure 401 "invalid_client"
                   "introspection requires a confidential client")]
    [(not (non-empty-string? token))
     (oauth-failure 400 "invalid_request" "token is required")]
    [else
     (define token-hash (codes:sha256-hex token))
     (define row (store:store-access-token-lookup st token-hash now))
     (cond
       [(not row) (hasheq 'active #f)]
       ;; Not this client's token: answer as if it does not exist.
       [(not (string=? (store:access-token-client-id row) client-id))
        (hasheq 'active #f)]
       [else
        (define account-id (store:access-token-account-id row))
        (hasheq 'active #t
                'token_type "Bearer"
                'client_id (store:access-token-client-id row)
                ;; A client-credentials token speaks for the client, so its
                ;; subject is the client id (RFC 9068 section 2.2).
                'sub (if account-id
                         (number->string account-id)
                         (store:access-token-client-id row))
                'scope (store:access-token-scope row)
                'exp (store:access-token-expires-at row))])]))

;; RFC 7009: the endpoint answers 200 whether or not the token existed, and
;; never reveals whether it belonged to someone else. A refresh token takes
;; its whole family with it.
(define (revoke! st client-id client-secret token)
  (define client (client-authenticate st client-id client-secret))
  (cond
    [(eq? client 'no-client-id)
     (oauth-failure 401 "invalid_client" "client authentication required")]
    [(or (eq? client 'unknown) (eq? client 'bad-secret))
     (oauth-failure 401 "invalid_client" "client authentication failed")]
    [(not (non-empty-string? token))
     (oauth-failure 400 "invalid_request" "token is required")]
    [else
     (define token-hash (codes:sha256-hex token))
     (define dropped (+ (store:store-access-token-revoke! st token-hash client-id)
                        (store:store-refresh-token-revoke! st token-hash client-id)))
     (store:store-audit-add! st "token-revoked" #f client-id)
     'ok]))

;; --- userinfo ---------------------------------------------------------

;; Bearer surface: the hash lookup is the only trust decision; the
;; account row supplies the claims. A client-credentials token has no
;; account, so it answers nothing — userinfo is the user's own claim set,
;; and a machine has no email to report.
(define (userinfo st token #:now [now (current-seconds)])
  (define row
    (and (non-empty-string? token)
         (store:store-access-token-lookup st (codes:sha256-hex token) now)))
  (define account-id
    (and row (store:access-token-account-id row)))
  (define account
    (and account-id (store:store-account-by-id st account-id)))
  (and account
       (hasheq 'sub (number->string (store:account-id account))
               'email (store:account-email account)
               'email_verified (store:account-email-verified? account))))

;; --- registration (self-service) --------------------------------------

;; A "signup" code needs an account row to hang on, so the address is
;; claimed (passwordless, unverified) when the code is minted. Such a row is
;; inert: it cannot log in, cannot hold an OAuth grant, and the code path
;; below is the only way a password ever reaches it.
(define (request-signup-code! st sender email
                              #:now [now (current-seconds)]
                              #:send [send mail:default-send])
  (define address (string-downcase (string-trim (or email ""))))
  (define account (and (non-empty-string? address)
                       (store:store-account-by-email st address)))
  (cond
    [(and account (store:account-password-hash account))
     ;; Already registered. The address owner hears about it; the form does
     ;; not, so this path stays indistinguishable from a first signup.
     (mail:send-code-email
      sender address
      "账号已存在"
      (string-append
       "这个邮箱已经注册过了，不需要再注册。\n\n"
       "如果忘记了密码，请在登录页使用「重置密码」。\n"
       "如非本人操作，请忽略本邮件。")
      #:send send)
     'ok]
    [else
     (define account-id
       (or (and account (store:account-id account))
           (store:store-account-add! st address #f)))
     (codes:issue-code!
      st account-id "signup"
      (lambda (code)
        (mail:send-code-email
         sender address
         "注册验证码"
         (string-append
          "您的注册验证码是 " code "，5 分钟内有效。\n\n"
          "如非本人操作，请忽略本邮件：没有验证码，账号不会被启用。")
         #:send send)
        (void))
      #:now now)
     'ok]))

;; A live "signup" code is mailbox proof that the address is the
;; registrant's, and the password goes through the same policy as reset.
;; An account that already holds a password is never overwritable here —
;; possession of a signup code must not become a password-reset shortcut.
(define (register! st email code password #:now [now (current-seconds)])
  (define account (store:store-account-by-email st (or email "")))
  (cond
    [(not account) 'unknown]
    [(store:account-disabled? account) 'disabled]
    [(store:account-password-hash account) 'exists]
    [(not (pw:password-acceptable? (or password ""))) 'weak-password]
    [(not (non-empty-string? (or code ""))) 'bad-code]
    [(not (codes:check-code! st (store:account-id account) "signup" code
                             #:now now))
     'bad-code]
    [else
     (store:store-account-set-password-hash!
      st (store:account-id account)
      (pw:password-hash-encode (pw:hash-password password)))
     (store:store-account-set-email-verified! st (store:account-id account))
     (store:store-audit-add! st "signup-ok" (store:account-id account) #f)
     'ok]))

;; --- RP-initiated logout (OIDC end-session) ---------------------------

(struct logout-redirect (uri state) #:transparent)
(struct logout-failure (error description) #:transparent)

;; Stateless issuer: there is no server-side session to destroy, so the
;; end-session endpoint exists to (1) let the client revoke the bearer
;; tokens it still holds, and (2) hand the browser back to the client
;; safely. "Safely" is the whole job here: the redirect target is taken from
;; the client record, never from the query string alone, and the token hint
;; must be one this issuer signed and addressed to that same client.
(define (end-session! st ring params)
  (define (ref key)
    (define v (assoc key params))
    (and v (non-empty-string? (cdr v)) (cdr v)))
  (define hint (ref "id_token_hint"))
  (define target (ref "post_logout_redirect_uri"))
  (define state (ref "state"))
  (define claims
    (and hint
         (let ([payload (tok:keyring-verify ring hint)])
           (and payload
                (with-handlers ([exn:fail? (lambda (_e) #f)])
                  (define v
                    (string->jsexpr (bytes->string/utf-8 payload)))
                  (and (hash? v) v))))))
  (cond
    [(not claims)
     (logout-failure
      "invalid_request"
      "id_token_hint is required and must be an ID token this issuer signed")]
    [else
     (define aud (hash-ref claims 'aud #f))
     (define client (and (string? aud) (store:store-client-lookup st aud)))
     (cond
       [(not client)
        (logout-failure "invalid_request"
                        "the ID token audience is not a registered client")]
       [(not target)
        ;; No place to send the browser: the service renders a local
        ;; "signed out" page instead of redirecting.
        (logout-redirect #f state)]
       [(member target (store:client-redirect-uris client))
        (revoke-by-hint! st claims client)
        (logout-redirect target state)]
       [else
        (logout-failure
         "invalid_request"
         "post_logout_redirect_uri is not registered for this client")])]))

;; The subject of the hint is the account whose tokens stop working now.
;; Expired hints are still honoured: a user may log out long after the
;; five-minute ID token life, and revoking is always safe.
(define (revoke-by-hint! st claims client)
  (define sub (hash-ref claims 'sub #f))
  (define id (and (string? sub) (string->number sub)))
  (define account (and id (store:store-account-by-id st id)))
  (when account
    (store:store-account-tokens-revoke! st id)
    (store:store-audit-add! st "logout" id (store:client-id client)))
  (void))


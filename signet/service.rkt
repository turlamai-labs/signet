#lang racket/base

;; The service layer: configuration, context assembly, and the HTTP
;; wiring that turns flow.rkt's decisions into a running OIDC
;; facade. Handlers are thin adapters — request bindings to plain
;; alists in, responses out; every decision belongs to flow.rkt and
;; every byte-shape to http.rkt. Configuration arrives as SIGNET_*
;; environment variables (systemd Environment= on the production
;; box); the loader takes an injectable getenv for tests.

(require racket/contract racket/string racket/list racket/random racket/file
         racket/match json
         net/base64 net/url (prefix-in codec: net/uri-codec)
         web-server/http
         (only-in web-server/http/bindings request-bindings)
         web-server/servlet-env
         (prefix-in jose: jose)
         (prefix-in f: "flow.rkt")
         (prefix-in h: "http.rkt")
         (prefix-in st: "store.rkt")
         (prefix-in tok: "tokens.rkt")
         (prefix-in ad: "admin.rkt")
         (prefix-in m: "mail.rkt"))

(provide
 (contract-out
  [config? (-> any/c boolean?)]
  [load-config (->* () (#:getenv (-> string? (or/c string? #f))) config?)]
  [config-issuer (-> config? string?)]
  [config-port (-> config? exact-nonnegative-integer?)]
  [config-mail-sender (-> config? (or/c m:mail-sender? #f))]
  [make-context (->* (config?) (#:send m:mail-send/c) context?)]
  [context? (-> any/c boolean?)]
  [context-store (-> context? st:store?)]
  [context-ring (-> context? tok:keyring?)]
  [context-send (-> context? m:mail-send/c)]
  [handle-authorize-get (-> context? (listof (cons/c string? string?))
                            response?)]
  [handle-authorize-post (->* (context? (listof (cons/c string? string?)))
                               (#:user-agent (or/c string? #f))
                               response?)]
  [handle-reset-get (-> context? response?)]
  [handle-reset-post (-> context? (listof (cons/c string? string?)) response?)]
  [handle-signup-get (-> context? response?)]
  [handle-signup-post (-> context? (listof (cons/c string? string?)) response?)]
  [handle-logout (-> context? (listof (cons/c string? string?)) response?)]
  [handle-account-get (-> context? (listof (cons/c string? string?)) response?)]
  [handle-account-post (-> context? (listof (cons/c string? string?)) response?)]
  [handle-admin-get (->* (context? (listof (cons/c string? string?)))
                         (#:cookie (or/c string? #f)) response?)]
  [handle-admin-login (-> context? (listof (cons/c string? string?)) response?)]
  [handle-admin-action (->* (context? (listof (cons/c string? string?)))
                            (#:cookie (or/c string? #f)) response?)]
  [handle-admin-logout (->* (context?) (#:cookie (or/c string? #f)) response?)]
  [cookie-value (-> (or/c string? #f) string? (or/c string? #f))]
  [admin-cookie-header (-> string? boolean? (listof header?))]
  [admin-cookie-clear (-> boolean? (listof header?))]
  [handle-token (-> context? (listof (cons/c string? string?))
                    (or/c string? #f) response?)]
  [handle-device-authorization (-> context? (listof (cons/c string? string?))
                                    (or/c string? #f) response?)]
  [handle-device-get (-> context? (listof (cons/c string? string?)) response?)]
  [handle-device-post (-> context? (listof (cons/c string? string?)) response?)]
  [handle-userinfo (-> context? (or/c string? #f) response?)]
  [handle-introspect (-> context? (listof (cons/c string? string?))
                         (or/c string? #f) response?)]
  [handle-revoke (-> context? (listof (cons/c string? string?))
                     (or/c string? #f) response?)]
  [method-not-allowed-response (-> string? response?)]
  [handle-discovery (-> context? response?)]
  [handle-jwks (-> context? response?)]
  [parse-basic-credentials
   (-> (or/c string? #f) (or/c (cons/c string? string?) #f))]
  [parse-bearer-token (-> (or/c string? #f) (or/c string? #f))]
  [bindings->params (-> list? (listof (cons/c string? string?)))]
  [not-found-response (-> response?)]
  [route (-> context? request? response?)]
  [run-service (-> config? any)]))

;; --- configuration ----------------------------------------------------

(struct config (issuer port db-path smtp-host smtp-port smtp-user
                       smtp-pass smtp-hostname smtp-from smtp-from-name
                       listen-ip))

;; Every variable has a testing/default value; production supplies
;; the real ones through the unit file. Missing SMTP settings simply
;; mean no mail leaves (code login unavailable until configured).
(define (load-config #:getenv [getenv (lambda (name) (getenv name))])
  (define (num name default)
    (define v (getenv name))
    (or (and v (string->number v)) default))
  (config
   (or (getenv "SIGNET_ISSUER") "http://localhost:8666")
   (num "SIGNET_PORT" 8666)
   (or (getenv "SIGNET_DB")
       (path->string (build-path (find-system-path 'temp-dir)
                                 "signet-service.db")))
   (getenv "SIGNET_SMTP_HOST")
   (num "SIGNET_SMTP_PORT" 465)
   (getenv "SIGNET_SMTP_USER")
   (smtp-pass getenv)
   (or (getenv "SIGNET_SMTP_HOSTNAME") "localhost")
   (smtp-from getenv (or (getenv "SIGNET_SMTP_USER") "")
              (or (getenv "SIGNET_SMTP_HOSTNAME") "localhost"))
   (or (getenv "SIGNET_SMTP_FROM_NAME") "signet")
   (or (getenv "SIGNET_LISTEN_IP") "127.0.0.1")))

;; The envelope sender must be a bare address on a verified domain;
;; the relay username ("resend") is a credential, not an address.
;; SIGNET_SMTP_FROM wins; a username that already looks like an
;; address is accepted; otherwise a no-reply@ on the EHLO hostname
;; keeps the failure mode a deliverability error, not a syntax 501.
(define (smtp-from getenv username hostname)
  (or (getenv "SIGNET_SMTP_FROM")
      (and (string-contains? username "@") username)
      (string-append "no-reply@" hostname)))

;; The password prefers a file (systemd credentials land as files;
;; environment lines are readable from /proc). A missing file with no
;; environment value simply leaves mail unconfigured.
(define (smtp-pass getenv)
  (define from-file
    (let ([path (getenv "SIGNET_SMTP_PASS_FILE")])
      (and path (file-exists? path)
           (string-trim (file->string path)))))
  (or (and from-file (positive? (string-length from-file)) from-file)
      (getenv "SIGNET_SMTP_PASS")))

;; The mailer exists only when SMTP is configured (missing settings simply
;; mean no mail leaves). Exported so the admin CLI mails through the same
;; environment names instead of re-deriving them.
(define (config-mail-sender cfg)
  (and (config-smtp-host cfg)
       (m:make-mail-sender
        (config-smtp-host cfg)
        (config-smtp-port cfg)
        (or (config-smtp-user cfg) "")
        (or (config-smtp-pass cfg) "")
        #:hostname (config-smtp-hostname cfg)
        #:from-address (config-smtp-from cfg)
        #:from-name (config-smtp-from-name cfg))))

;; --- context ----------------------------------------------------------

;; One store, one keyring, one mailer per process. The keyring loads
;; persisted seeds (newest signs) and self-seeds on first boot, so
;; tokens keep validating across restarts either way.
(struct context (store ring sender send config))

(define (make-context cfg #:send [send m:default-send])
  (define store (st:open-store! (config-db-path cfg)))
  (define persisted (st:store-signing-keys store))
  (define ring
    (if (pair? persisted)
        (tok:make-keyring
         (for/list ([ks (in-list persisted)])
           (tok:make-signet-key
            #:kid (car ks)
            #:seed (jose:base64url-decode (cdr ks)))))
        (let* ([seed (crypto-random-bytes 32)]
               [k (tok:make-signet-key #:seed seed)])
          (st:store-signing-key-add!
           store (tok:signet-key-kid k) (jose:base64url-encode seed))
          (tok:make-keyring (list k)))))
  (context store ring
           (config-mail-sender cfg)
           send
           cfg))

;; --- request adapters -------------------------------------------------

;; request-bindings pairs ((lowercased symbol . string) ...) to the
;; plain string alists the handlers speak.
(define (bindings->params pairs)
  (for/list ([p (in-list pairs)])
    (cons (symbol->string (car p)) (cdr p))))

;; RFC 6749 section 2.3.1: Basic with base64(client_id:client_secret),
;; both parts percent-encoded. Total over anything else.
(define (parse-basic-credentials header)
  (and header
       (let ([trimmed (string-trim header)])
         (and (regexp-match? #px"^Basic +[A-Za-z0-9+/=]+$" trimmed)
              (parse-basic-body trimmed)))))

;; The b64 body decodes to id:secret with both parts percent-encoded.
(define (parse-basic-body header)
  (with-handlers ([exn:fail? (lambda (e) #f)])
    (define b64 (cadr (regexp-match #px"^Basic +(.+)$" header)))
    (define decoded
      (bytes->string/utf-8 (base64-decode (string->bytes/utf-8 b64))))
    (define split
      (for/or ([c (in-string decoded)] [n (in-naturals)])
        (and (char=? c #\:) n)))
    (and split
         (cons (codec:uri-decode (substring decoded 0 split))
               (codec:uri-decode (substring decoded (add1 split)))))))

;; RFC 6750 section 2.1: Authorization: Bearer <token>.
(define (parse-bearer-token header)
  (and header
       (let ([m (regexp-match #px"^Bearer +([A-Za-z0-9._~+/-]+=*)$" header)])
         (and m (cadr m)))))

;; The Authorization header value of a request, if present.
(define (request-header-value req name)
  (define hd
    (findf (lambda (h)
             (string-ci=? (bytes->string/latin-1 (header-field h))
                          (bytes->string/latin-1 name)))
           (request-headers/raw req)))
  (and hd (bytes->string/utf-8 (header-value hd))))

;; --- handlers ---------------------------------------------------------

(define (handle-discovery ctx)
  (h:discovery-response (config-issuer (context-config ctx))))

(define (handle-jwks ctx)
  (h:jwks-response (context-ring ctx)))

;; GET /authorize: validate, then show the form (errors either
;; redirect home or render, per the trust ladder).
(define (handle-authorize-get ctx params)
  (define result
    (f:authorize-request-validate (context-store ctx) params))
  (cond
    [(f:auth-request? result)
     (h:login-form-response
      "/authorize" (f:encode-auth-request (context-ring ctx) result))]
    [(f:authorize-failure-redirect-uri result)
     (h:redirect-response
      (h:append-query
       (f:authorize-failure-redirect-uri result)
       `((error . ,(f:authorize-failure-error result))
         (error_description . ,(f:authorize-failure-description result))
         (state . ,(or (f:authorize-failure-state result) "")))))]
    [else
     (h:authorize-error-page (f:authorize-failure-error result)
                              (f:authorize-failure-description result))]))

;; POST /authorize: intent=send mails a one-time code; intent=login
;; (the default) runs the credential step and either redirects with
;; the code or re-renders the form with a fixed-vocabulary error.
(define (handle-authorize-post ctx params #:user-agent [user-agent #f])
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define ring (context-ring ctx))
  (define store (context-store ctx))
  (define request (ref "request"))
  (define ar (and request (f:decode-auth-request ring request)))
  (cond
    [(not ar)
     ;; The signed request is the anchor; without it there is nothing
     ;; to re-render — the RP restarts the flow.
     (h:authorize-error-page
      "invalid_request" "登录请求无效或已过期，请从应用重新发起登录。")]
    [(string=? (or (ref "intent") "login") "send")
     ;; A mail-relay failure is an ordinary bad turn: fixed text, no
     ;; internals, and the flow stays restartable from the same form.
     (define outcome
       (with-handlers ([exn:fail?
                        (lambda (e)
                          (log-signet "code mail failed: ~a"
                                      (exn-message e))
                          'send-failed)])
         (f:request-login-code! store (context-sender ctx)
                                (or (ref "email") "")
                                #:send (context-send ctx))
         'code-sent))
     (h:login-form-response "/authorize" request #:error outcome)]
    [else
     (define result
       (f:login! store ring (or (ref "email") "")
                 (ref "password") (ref "code") ar
                 #:user-agent user-agent))
     (if (f:code-redirect? result)
         (h:redirect-response
          (h:append-query
           (f:code-redirect-uri result)
           `((code . ,(f:code-redirect-code result))
             (state . ,(or (f:code-redirect-state result) ""))
             (iss . ,(config-issuer (context-config ctx))))))
         (h:login-form-response "/authorize" request
                                #:error (f:login-retry-reason result)))]))

;; The client credential arrives as HTTP Basic when present, else as the
;; form's client_id (public clients have no secret). One helper so /token,
;; /introspect and /revoke cannot disagree about it.
(define (client-credentials params basic-header)
  (define basic (parse-basic-credentials basic-header))
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (values (or (and basic (car basic)) (ref "client_id"))
          (or (and basic (cdr basic)) (ref "client_secret"))))

(define (form-ref params key)
  (define hit (assoc key params string=?))
  (and hit (cdr hit)))

;; POST /token
(define (handle-token ctx params basic-header)
  (define-values (client-id client-secret)
    (client-credentials params basic-header))
  (define result
    (f:token-exchange! (context-store ctx) (context-ring ctx)
                       (config-issuer (context-config ctx))
                       (or client-id "")
                       client-secret
                       params))
  (if (f:token-success? result)
      (h:token-success-response
       (f:token-success-access-token result)
       "Bearer"
       (f:token-success-expires-in result)
       (f:token-success-id-token result)
       #:scope (f:token-success-scope result)
       #:refresh-token (f:token-success-refresh-token result))
      (h:oauth-error-response
       (f:oauth-failure-error result)
       (f:oauth-failure-description result)
       #:status (if (= 401 (f:oauth-failure-status result)) 401 400))))

;; POST /device_authorization (RFC 8628 section 3.1). The device names its
;; client and asks for scopes; a person approves later on /device.
(define (handle-device-authorization ctx params basic-header)
  (define-values (basic-id _secret) (client-credentials params basic-header))
  (define client-id (or basic-id (form-ref params "client_id") ""))
  (define result
    (f:device-authorize! (context-store ctx) client-id
                         (form-ref params "scope")))
  (cond
    [(f:device-grant? result)
     (define issuer (config-issuer (context-config ctx)))
     (define user-code (f:device-grant-user-code result))
     (h:device-authorization-response
      (hasheq 'device_code (f:device-grant-device-code result)
              'user_code user-code
              'verification_uri (string-append issuer "/device")
              'verification_uri_complete
              (string-append issuer "/device?user_code=" user-code)
              'expires_in (f:device-grant-expires-in result)
              'interval (f:device-grant-interval result)))]
    [else
     (h:oauth-error-response
      (f:oauth-failure-error result)
      (f:oauth-failure-description result)
      #:status 400)]))

;; GET /device: either the place to type a code, or (when the code is
;; already known from verification_uri_complete) the approval screen.
(define (handle-device-get ctx params)
  (define user-code (or (form-ref params "user_code") ""))
  (cond
    [(string=? (string-trim user-code) "")
     (h:device-code-page-response)]
    [else
     (define row (f:device-lookup-user-code (context-store ctx) user-code))
     (cond
       [(not row) (h:device-code-page-response #:error 'unknown-code)]
       [(not (eq? (st:device-code-status row) 'pending))
        (h:device-code-page-response #:error 'closed)]
       [else
        (h:device-approve-page-response
         (string-trim user-code)
         (st:device-code-client-id row)
         (st:device-code-scope row))])]))

;; POST /device: intent=check reads the typed code, intent=send mails a
;; login code, intent=approve/deny decides the grant.
(define (handle-device-post ctx params)
  (define store (context-store ctx))
  (define user-code (or (form-ref params "user_code") ""))
  (define intent (or (form-ref params "intent") "check"))
  (define (ref key) (form-ref params key))
  (cond
    [(string=? intent "check")
     (define row (f:device-lookup-user-code store user-code))
     (cond
       [(not row) (h:device-code-page-response #:error 'unknown-code)]
       [(not (eq? (st:device-code-status row) 'pending))
        (h:device-code-page-response #:error 'closed)]
       [else
        (h:device-approve-page-response
         (string-trim user-code)
         (st:device-code-client-id row)
         (st:device-code-scope row))])]
    [(string=? intent "send")
     ;; A mail failure is an ordinary bad turn here too: fixed text, no
     ;; internals, and the same screen can retry.
     (define outcome
       (with-handlers ([exn:fail?
                        (lambda (e)
                          (log-signet "device code mail failed: ~a"
                                      (exn-message e))
                          'send-failed)])
         (f:request-login-code! store (context-sender ctx) (or (ref "email") "")
                                #:send (context-send ctx))
         'code-sent))
     (define row (f:device-lookup-user-code store user-code))
     (if row
         (h:device-approve-page-response
          (string-trim user-code)
          (st:device-code-client-id row)
          (st:device-code-scope row)
          #:error outcome)
         (h:device-code-page-response #:error outcome))]
    [else
     (define result
       (f:device-approve! store user-code (or (ref "email") "")
                          (ref "password") (ref "code")
                          #:approve? (string=? intent "approve")))
     (cond
       [(eq? result 'approved) (h:device-result-response #t)]
       [(eq? result 'denied) (h:device-result-response #f)]
       [(eq? result 'unknown-code) (h:device-code-page-response #:error 'unknown-code)]
       [(eq? result 'closed) (h:device-code-page-response #:error 'closed)]
       [(eq? result 'expired) (h:device-code-page-response #:error 'expired)]
       [(eq? result 'code-sent) (h:device-code-page-response #:error 'code-sent)]
       [else
        ;; A credential that did not pass keeps the person on the approval
        ;; screen for the same code, with a fixed-vocabulary line.
        (define row (f:device-lookup-user-code store user-code))
        (if row
            (h:device-approve-page-response
             (string-trim user-code)
             (st:device-code-client-id row)
             (st:device-code-scope row)
             #:error result)
            (h:device-code-page-response #:error 'unknown-code))])]))

;; POST /introspect (RFC 7662) and POST /revoke (RFC 7009).
(define (handle-introspect ctx params basic-header)
  (define-values (client-id client-secret)
    (client-credentials params basic-header))
  (define result
    (f:introspect (context-store ctx) (or client-id "") client-secret
                  (or (form-ref params "token") "")))
  (cond
    [(f:oauth-failure? result)
     (h:oauth-error-response
      (f:oauth-failure-error result)
      (f:oauth-failure-description result)
      #:status (if (= 401 (f:oauth-failure-status result)) 401 400))]
    [else (h:introspection-response result)]))

(define (handle-revoke ctx params basic-header)
  (define-values (client-id client-secret)
    (client-credentials params basic-header))
  (define result
    (f:revoke! (context-store ctx) (or client-id "") client-secret
               (or (form-ref params "token") "")))
  (cond
    [(f:oauth-failure? result)
     (h:oauth-error-response
      (f:oauth-failure-error result)
      (f:oauth-failure-description result)
      #:status (if (= 401 (f:oauth-failure-status result)) 401 400))]
    [else (h:revocation-response)]))

;; GET /userinfo: Bearer only.
(define (handle-userinfo ctx bearer-header)
  (define token (parse-bearer-token bearer-header))
  (define claims (and token (f:userinfo (context-store ctx) token)))
  (if claims
      (h:userinfo-response claims)
      (h:bearer-unauthorized-response
       (if token "the access token is unknown or expired"
           "an access token is required"))))

;; --- cookies ----------------------------------------------------------

;; "a=1; b=2" -> the value of b. Case-sensitive names, trimmed values.
(define (cookie-value header name)
  (and header
       (for/or ([part (in-list (string-split header ";"))])
         (define t (string-trim part))
         (define eq (for/or ([c (in-string t)] [i (in-naturals)])
                      (and (char=? c #\=) i)))
         (and eq
              (string=? (string-trim (substring t 0 eq)) name)
              (substring t (add1 eq))))))

;; The admin cookie is scoped to /admin, unreadable from script, and not
;; sent cross-site. Secure rides only when the issuer is https so a local
;; http run still works.
(define (admin-cookie-header token secure?)
  (list
   (make-header
    #"Set-Cookie"
    (string->bytes/utf-8
     (string-append "signet_admin=" token
                    "; Path=/admin; HttpOnly; SameSite=Strict; Max-Age="
                    (number->string ad:admin-session-ttl-seconds)
                    (if secure? "; Secure" ""))))))

(define (admin-cookie-clear secure?)
  (list
   (make-header
    #"Set-Cookie"
    (string->bytes/utf-8
     (string-append "signet_admin=; Path=/admin; HttpOnly; "
                    "SameSite=Strict; Max-Age=0"
                    (if secure? "; Secure" ""))))))

(define (https-issuer? ctx)
  (string-prefix? (config-issuer (context-config ctx)) "https://"))

;; --- password reset ---------------------------------------------------

(define (handle-reset-get ctx)
  (h:reset-page-response))

(define (handle-reset-post ctx params)
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define store (context-store ctx))
  (cond
    [(string=? (or (ref "intent") "reset") "send")
     (define outcome
       (if (not (context-sender ctx))
           'error
           (with-handlers ([exn:fail?
                            (lambda (e)
                              (log-signet "reset mail failed: ~a" (exn-message e))
                              'error)])
             (f:request-reset-code! store (context-sender ctx)
                                    (or (ref "email") "")
                                    #:send (context-send ctx))
             'sent)))
     (h:reset-page-response #:notice outcome)]
    [else
     (define status
       (f:reset-password! store (or (ref "email") "") (or (ref "code") "")
                          (or (ref "password") "")))
     (h:reset-page-response
      #:notice (case status
                 [(ok) 'reset-ok]
                 [(bad-code) 'bad-code]
                 [(weak-password) 'weak-password]
                 [else 'error]))]))

;; --- registration and RP-initiated logout ----------------------------

(define (handle-signup-get ctx)
  (h:signup-page-response))

(define (handle-signup-post ctx params)
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define store (context-store ctx))
  (define email (or (ref "email") ""))
  (cond
    [(string=? (or (ref "intent") "signup") "send")
     (define outcome
       (if (not (context-sender ctx))
           'error
           (with-handlers ([exn:fail?
                            (lambda (e)
                              (log-signet "signup mail failed: ~a" (exn-message e))
                              'error)])
             (f:request-signup-code! store (context-sender ctx) email
                                     #:send (context-send ctx))
             'sent)))
     (h:signup-page-response #:notice outcome #:email email)]
    [else
     (define status
       (f:register! store email (or (ref "code") "") (or (ref "password") "")))
     (case status
       [(ok) (h:signup-done-response email)]
       [(exists) (h:signup-page-response #:notice 'exists #:email email)]
       [(bad-code) (h:signup-page-response #:notice 'bad-code #:email email)]
       [(weak-password) (h:signup-page-response #:notice 'weak-password #:email email)]
       [else (h:signup-page-response #:notice 'error #:email email)])]))

;; OIDC RP-initiated logout (end_session_endpoint). GET and POST both
;; arrive here; the decision belongs to flow.rkt, the shaping here.
(define (handle-logout ctx params)
  (define outcome
    (f:end-session! (context-store ctx) (context-ring ctx) params))
  (cond
    [(f:logout-redirect? outcome)
     (define target (f:logout-redirect-uri outcome))
     (define state (f:logout-redirect-state outcome))
     (if target
         (h:redirect-response
          (if state (h:append-query target (list (cons 'state state))) target))
         (h:signed-out-response))]
    [(f:logout-failure? outcome)
     (h:authorize-error-page (f:logout-failure-error outcome)
                             (f:logout-failure-description outcome))]
    [else (h:signed-out-response)]))

;; --- account page (mailed link) ---------------------------------------

(define (login-events->rows store account-id)
  (for/list ([e (in-list (st:store-login-events store account-id #:limit 20))])
    (hasheq 'at (st:login-event-at e)
            'device (or (st:login-event-user-agent e) "未知设备")
            'client (st:login-event-client-id e))))

(define (account-page-response ctx token account #:notice [notice #f])
  (h:account-page-response
   (st:account-email account)
   (login-events->rows (context-store ctx) (st:account-id account))
   token #:notice notice))

;; The signed link in the query string is the whole credential; a bad or
;; expired one falls back to the "mail me a link" form rather than a bare
;; error.
(define (handle-account-get ctx params)
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define store (context-store ctx))
  (define token (ref "t"))
  (define account-id
    (and token (f:verify-account-link (context-ring ctx) token)))
  (define account (and account-id (st:store-account-by-id store account-id)))
  (cond
    [(and account (not (st:account-disabled? account)))
     (account-page-response ctx token account)]
    [token (h:account-link-form-response #:notice 'link-bad)]
    [else (h:account-link-form-response)]))

(define (handle-account-post ctx params)
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define store (context-store ctx))
  (define token (ref "t"))
  (cond
    [(and token (string=? (or (ref "action") "") "revoke-all"))
     (define account-id
       (f:verify-account-link (context-ring ctx) token))
     (define account (and account-id (st:store-account-by-id store account-id)))
     (cond
       [(not account) (h:account-link-form-response #:notice 'link-bad)]
       [else
        (f:revoke-account-sessions! store account-id #:reason "account-page")
        (account-page-response ctx token account #:notice 'revoked)])]
    [else
     (if (not (context-sender ctx))
         (h:account-link-form-response #:notice 'error)
         (with-handlers ([exn:fail?
                          (lambda (e)
                            (log-signet "account link mail failed: ~a"
                                        (exn-message e))
                            (h:account-link-form-response #:notice 'error))])
           (f:request-account-link! store (context-ring ctx) (context-sender ctx)
                                    (config-issuer (context-config ctx))
                                    (or (ref "email") "")
                                    #:send (context-send ctx))
           (h:account-link-form-response #:notice 'ok)))]))

;; --- admin console ----------------------------------------------------

(define (admin-session-of ctx cookie)
  (ad:admin-session-lookup (context-store ctx)
                           (cookie-value cookie "signet_admin")))

;; Fixed vocabulary, so the redirect target cannot become an echo.
(define (admin-notice token)
  (cond
    [(not token) #f]
    [(string=? token "disabled") 'disabled]
    [(string=? token "enabled") 'enabled]
    [(string=? token "deleted") 'deleted]
    [(string=? token "self") 'self]
    [(string=? token "not-found") 'not-found]
    [(string=? token "confirm") 'confirm]
    [(string=? token "csrf") 'csrf]
    [(string=? token "client-added") 'client-added]
    [(string=? token "client-rotated") 'client-rotated]
    [(string=? token "client-deleted") 'client-deleted]
    [(string=? token "client-exists") 'client-exists]
    [(string=? token "client-missing") 'client-missing]
    [(string=? token "client-bad") 'client-bad]
    [else #f]))

(define (redirect-to uri #:headers [headers '()])
  (response/full 302 #"Found" (current-seconds)
                 #"text/html; charset=utf-8"
                 (append headers
                         (list (make-header #"Location"
                                            (string->bytes/utf-8 uri))))
                 '()))

(define (render-admin ctx session #:notice [notice #f])
  (define store (context-store ctx))
  (define account (st:store-account-by-id store
                                          (st:admin-session-account-id session)))
  (h:admin-page-response
   (if account (st:account-email account) "(unknown)")
   (for/list ([a (in-list (st:store-account-list store))])
     (hasheq 'email (st:account-email a)
             'verified? (st:account-email-verified? a)
             'disabled? (st:account-disabled? a)
             'admin? (st:account-admin? a)))
   (for/list ([c (in-list (st:store-client-list store))])
     (hasheq 'client-id (st:client-id c)
             'scope (st:client-scope c)
             'redirect-uris (string-join (st:client-redirect-uris c) " ")
             'secret? (and (st:client-secret-hash c) #t)))
   (for/list ([e (in-list (st:store-audit-list store #:limit 50))])
     (hasheq 'at (st:audit-event-at e)
             'kind (st:audit-event-kind e)
             'account-id (st:audit-event-account-id e)
             'detail (st:audit-event-detail e)))
   (st:admin-session-csrf session)
   #:notice notice))

(define (handle-admin-get ctx params #:cookie [cookie #f])
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define session (admin-session-of ctx cookie))
  (cond
    [(not session) (h:admin-login-response)]
    [else (render-admin ctx session #:notice (admin-notice (ref "n")))]))

(define (handle-admin-login ctx params)
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define store (context-store ctx))
  (cond
    [(string=? (or (ref "intent") "") "send")
     (define outcome
       (if (not (context-sender ctx))
           'error
           (with-handlers ([exn:fail?
                            (lambda (e)
                              (log-signet "admin code mail failed: ~a"
                                          (exn-message e))
                              'error)])
             (f:request-login-code! store (context-sender ctx)
                                    (or (ref "email") "")
                                    #:send (context-send ctx))
             'sent)))
     (h:admin-login-response #:notice outcome)]
    [else
     (define admin-id
       (ad:admin-login! store (or (ref "email") "") (or (ref "password") "")
                        (or (ref "code") "")))
     (cond
       [(not admin-id) (h:admin-login-response #:notice 'admin-bad)]
       [else
        (define-values (token csrf) (ad:admin-session-open! store admin-id))
        ;; csrf is unused here (it lives in the session row and rides the
        ;; first dashboard render); bound for clarity of the call shape.
        (void csrf)
        (redirect-to "/admin"
                     #:headers (admin-cookie-header token (https-issuer? ctx)))])]))

(define (client-id-shape? id)
  (and (regexp-match? #px"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$" id) #t))

;; A scope token is an RFC 6749 section 3.3 scope-token; the allowlist is
;; ours to write, but it must be storable and comparable verbatim.
(define (scope-allowlist-normalize raw)
  (define items
    (filter (lambda (s) (not (string=? s "")))
            (string-split (string-trim raw))))
  (and (not (null? items))
       (andmap (lambda (s) (and (regexp-match? #px"^[A-Za-z0-9._:-]+$" s) #t))
               items)
       (string-join items " ")))

(define (split-space raw)
  (filter (lambda (s) (not (string=? s ""))) (string-split (string-trim raw))))

(define (client-secret-new)
  (jose:base64url-encode (crypto-random-bytes 32)))

;; Client administration answers with either a notice symbol (redirect
;; back to the console) or a response: a fresh secret exists in exactly
;; one place, the page that renders it, and the redirect cannot carry it.
(define (admin-client-action store self-id action ref)
  (define client-id (string-trim (or (ref "client_id") "")))
  (define (audit kind)
    (st:store-audit-add! store kind self-id client-id))
  (define (rotate)
    (define secret (client-secret-new))
    (st:store-client-set-secret! store client-id secret)
    (audit "admin-client-rotate")
    (h:admin-client-secret-response client-id secret))
  (cond
    [(string=? action "client-add")
     (define scope (scope-allowlist-normalize (or (ref "scope") "")))
     (define redirects (split-space (or (ref "redirect_uris") "")))
     (define public? (string=? (or (ref "secret_mode") "generate") "public"))
     (cond
       [(or (not (client-id-shape? client-id)) (not scope)
            (and public? (null? redirects)))
        "client-bad"]
       [(st:store-client-lookup store client-id) "client-exists"]
       [else
        (define secret (and (not public?) (client-secret-new)))
        (st:store-client-add! store client-id redirects #:secret secret #:scope scope)
        (audit "admin-client-add")
        (if secret (h:admin-client-secret-response client-id secret)
            "client-added")])]
    [(not (st:store-client-lookup store client-id)) "client-missing"]
    [(string=? action "client-rotate") (rotate)]
    [(string=? action "client-delete")
     (cond
       [(not (string=? (or (ref "confirm") "") "delete")) "confirm"]
       [else
        (st:store-client-delete! store client-id)
        (audit "admin-client-delete")
        "client-deleted"])]
    [else "bad-action"]))

(define (handle-admin-action ctx params #:cookie [cookie #f])
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define store (context-store ctx))
  (define session (admin-session-of ctx cookie))
  (cond
    [(not session) (h:admin-login-response)]
    [(not (string=? (or (ref "csrf") "") (st:admin-session-csrf session)))
     (render-admin ctx session #:notice 'csrf)]
    [else
     (define self-id (st:admin-session-account-id session))
     (define email (or (ref "email") ""))
     (define account (st:store-account-by-email store email))
     (define action (or (ref "action") ""))
     (define (audit kind)
       (st:store-audit-add! store kind self-id email))
     (define outcome
       (cond
         [(string-prefix? action "client-") (admin-client-action store self-id action ref)]
         [(not account) "not-found"]
         [(and (= (st:account-id account) self-id)
               (or (string=? action "disable") (string=? action "delete")))
          "self"]
         [(string=? action "disable")
          (st:store-account-set-disabled! store (st:account-id account) #t)
          (audit "admin-disable")
          "disabled"]
         [(string=? action "enable")
          (st:store-account-set-disabled! store (st:account-id account) #f)
          (audit "admin-enable")
          "enabled"]
         [(and (string=? action "delete")
               (string=? (or (ref "confirm") "") "delete"))
          (st:store-account-delete! store (st:account-id account))
          (audit "admin-delete-account")
          "deleted"]
         [(string=? action "delete") "confirm"]
         [else "bad-action"]))
     (if (response? outcome)
         outcome
         (redirect-to (string-append "/admin?n=" outcome)))]))

(define (handle-admin-logout ctx #:cookie [cookie #f])
  (ad:admin-session-close! (context-store ctx)
                           (cookie-value cookie "signet_admin"))
  (redirect-to "/admin" #:headers (admin-cookie-clear (https-issuer? ctx))))

;; --- routing ----------------------------------------------------------

(define (not-found-response)
  (response/full
   404 #"Not Found" (current-seconds)
   #"application/json; charset=utf-8" '()
   (list #"{\"error\":\"not_found\"}")))

;; 405 with the single method the endpoint accepts, so a probing client
;; learns the shape without guessing.
(define (method-not-allowed-response name)
  (response/full
   405 #"Method Not Allowed" (current-seconds)
   #"application/json; charset=utf-8"
   (list (make-header #"Allow" #"POST"))
   (list (string->bytes/utf-8
          (jsexpr->string
           (hasheq 'error "invalid_request"
                   'error_description
                   (format "the ~a endpoint requires POST" name)))))))

;; The whole facade as one request -> response function (serve/servlet
;; app shape; tests drive the handlers directly).
(define (route ctx req)
  (define segments
    (map path/param-path (url-path (request-uri req))))
  (cond
    [(equal? segments '(".well-known" "openid-configuration"))
     (handle-discovery ctx)]
    [(equal? segments '("jwks")) (handle-jwks ctx)]
    [(equal? segments '("authorize"))
     (if (bytes=? (request-method req) #"POST")
         (handle-authorize-post ctx (bindings->params (request-bindings req))
                               #:user-agent (request-header-value req #"User-Agent"))
         (handle-authorize-get ctx (bindings->params (request-bindings req))))]
    [(equal? segments '("reset"))
     (if (bytes=? (request-method req) #"POST")
         (handle-reset-post ctx (bindings->params (request-bindings req)))
         (handle-reset-get ctx))]
    [(equal? segments '("signup"))
     (if (bytes=? (request-method req) #"POST")
         (handle-signup-post ctx (bindings->params (request-bindings req)))
         (h:signup-page-response))]
    [(equal? segments '("logout"))
     (handle-logout ctx (bindings->params (request-bindings req)))]
    [(equal? segments '("account"))
     (if (bytes=? (request-method req) #"POST")
         (handle-account-post ctx (bindings->params (request-bindings req)))
         (handle-account-get ctx (bindings->params (request-bindings req))))]
    [(equal? segments '("admin"))
     (handle-admin-get ctx (bindings->params (request-bindings req))
                       #:cookie (request-header-value req #"Cookie"))]
    [(equal? segments '("admin" "login"))
     (if (bytes=? (request-method req) #"POST")
         (handle-admin-login ctx (bindings->params (request-bindings req)))
         (h:admin-login-response))]
    [(equal? segments '("admin" "action"))
     (if (bytes=? (request-method req) #"POST")
         (handle-admin-action ctx (bindings->params (request-bindings req))
                              #:cookie (request-header-value req #"Cookie"))
         (not-found-response))]
    [(equal? segments '("admin" "logout"))
     (handle-admin-logout ctx
                          #:cookie (request-header-value req #"Cookie"))]
    [(equal? segments '("device"))
     (if (bytes=? (request-method req) #"POST")
         (handle-device-post ctx (bindings->params (request-bindings req)))
         (handle-device-get ctx (bindings->params (request-bindings req))))]
    [(equal? segments '("device_authorization"))
     (if (bytes=? (request-method req) #"POST")
         (handle-device-authorization
          ctx (bindings->params (request-bindings req))
          (request-header-value req #"Authorization"))
         (method-not-allowed-response "device_authorization"))]
    [(equal? segments '("token"))
     (if (bytes=? (request-method req) #"POST")
         (handle-token ctx (bindings->params (request-bindings req))
                       (request-header-value req #"Authorization"))
         (h:oauth-error-response "invalid_request"
                                 "the token endpoint requires POST"))]
    [(equal? segments '("introspect"))
     (if (bytes=? (request-method req) #"POST")
         (handle-introspect ctx (bindings->params (request-bindings req))
                            (request-header-value req #"Authorization"))
         (method-not-allowed-response "introspect"))]
    [(equal? segments '("revoke"))
     (if (bytes=? (request-method req) #"POST")
         (handle-revoke ctx (bindings->params (request-bindings req))
                        (request-header-value req #"Authorization"))
         (method-not-allowed-response "revoke"))]
    [(equal? segments '("userinfo"))
     (handle-userinfo ctx (request-header-value req #"Authorization"))]
    [else (not-found-response)]))

;; --- entry ------------------------------------------------------------

;; Blocking foreground service (systemd runs this process; SIGTERM
;; ends it). Listens on the configured IP only — production fronts it
;; with the platform's TLS reverse proxy.
(define (run-service cfg)
  (define ctx (make-context cfg))
  (log-signet "signet listening on ~a (issuer ~a)"
              (config-port cfg) (config-issuer cfg))
  (serve/servlet
   (lambda (req) (route ctx req))
   #:port (config-port cfg)
   #:listen-ip (config-listen-ip cfg)
   #:servlet-regexp #rx""
   #:launch-browser? #f
   #:banner? #f
   #:command-line? #t
   #:stateless? #t))

;; Minimal logger until the service grows a real one. stderr, not
;; racket's logger: log-message without a receiver writes nothing, and
;; the journal only ever saw stderr anyway.
(define (log-signet fmt . args)
  (eprintf "signet: ~a\n" (apply format fmt args)))

(module+ main
  (run-service (load-config)))

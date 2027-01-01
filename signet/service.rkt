#lang racket/base

;; The service layer: configuration, context assembly, and the HTTP
;; wiring that turns flow.rkt's decisions into a running OIDC
;; facade. Handlers are thin adapters — request bindings to plain
;; alists in, responses out; every decision belongs to flow.rkt and
;; every byte-shape to http.rkt. Configuration arrives as SIGNET_*
;; environment variables (systemd Environment= on the production
;; box); the loader takes an injectable getenv for tests.

(require racket/contract racket/string racket/list racket/random racket/file
         racket/match
         net/base64 net/url (prefix-in codec: net/uri-codec)
         web-server/http
         (only-in web-server/http/bindings request-bindings)
         web-server/servlet-env
         (prefix-in jose: jose)
         (prefix-in f: "flow.rkt")
         (prefix-in h: "http.rkt")
         (prefix-in st: "store.rkt")
         (prefix-in tok: "tokens.rkt")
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
  [handle-authorize-post (-> context? (listof (cons/c string? string?))
                             response?)]
  [handle-token (-> context? (listof (cons/c string? string?))
                    (or/c string? #f) response?)]
  [handle-userinfo (-> context? (or/c string? #f) response?)]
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
(define (handle-authorize-post ctx params)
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
                 (ref "password") (ref "code") ar))
     (if (f:code-redirect? result)
         (h:redirect-response
          (h:append-query
           (f:code-redirect-uri result)
           `((code . ,(f:code-redirect-code result))
             (state . ,(or (f:code-redirect-state result) ""))
             (iss . ,(config-issuer (context-config ctx))))))
         (h:login-form-response "/authorize" request
                                #:error (f:login-retry-reason result)))]))

;; POST /token: the client credential comes from the Basic header
;; when present, else the body's public client_id.
(define (handle-token ctx params basic-header)
  (define basic (parse-basic-credentials basic-header))
  (define (ref key)
    (define hit (assoc key params string=?))
    (and hit (cdr hit)))
  (define client-id (or (and basic (car basic)) (ref "client_id")))
  (define client-secret (and basic (cdr basic)))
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
       (f:token-success-id-token result))
      (h:oauth-error-response
       (f:oauth-failure-error result)
       (f:oauth-failure-description result)
       #:status (if (= 401 (f:oauth-failure-status result)) 401 400))))

;; GET /userinfo: Bearer only.
(define (handle-userinfo ctx bearer-header)
  (define token (parse-bearer-token bearer-header))
  (define claims (and token (f:userinfo (context-store ctx) token)))
  (if claims
      (h:userinfo-response claims)
      (h:bearer-unauthorized-response
       (if token "the access token is unknown or expired"
           "an access token is required"))))

;; --- routing ----------------------------------------------------------

(define (not-found-response)
  (response/full
   404 #"Not Found" (current-seconds)
   #"application/json; charset=utf-8" '()
   (list #"{\"error\":\"not_found\"}")))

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
         (handle-authorize-post ctx (bindings->params (request-bindings req)))
         (handle-authorize-get ctx (bindings->params (request-bindings req))))]
    [(equal? segments '("token"))
     (if (bytes=? (request-method req) #"POST")
         (handle-token ctx (bindings->params (request-bindings req))
                       (request-header-value req #"Authorization"))
         (h:oauth-error-response "invalid_request"
                                 "the token endpoint requires POST"))]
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

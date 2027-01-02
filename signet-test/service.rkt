#lang racket/base

;; The service layer: configuration loading, context assembly
;; (signing keys persist across restarts), the request adapters
;; (Basic and Bearer parsing), and every route handler driven as
;; plain data — no sockets anywhere.

(require rackunit racket/string racket/list json net/base64 net/url racket/promise racket/file
         web-server/http
         (prefix-in svc: "../signet/service.rkt")
         (prefix-in f: "../signet/flow.rkt")
         (prefix-in st: "../signet/store.rkt")
         (prefix-in pw: "../signet/password.rkt")
         (prefix-in tok: "../signet/tokens.rkt")
         "../signet/private/tmp.rkt"
         (prefix-in jose: jose))

;; Response bodies ride the output writer; headers are a plain list.
(define (body-bytes resp)
  (define o (open-output-bytes))
  ((response-output resp) o)
  (get-output-bytes o))
(define (html-of resp) (bytes->string/utf-8 (body-bytes resp)))
(define (json-of resp) (string->jsexpr (html-of resp)))
(define (header-of resp name)
  (define hd
    (findf (lambda (h)
             (string-ci=? (bytes->string/latin-1 (header-field h))
                          (bytes->string/latin-1 name)))
           (response-headers resp)))
  (and hd (bytes->string/utf-8 (header-value hd))))
(define (request-field-of html)
  (define m (regexp-match #px"name=\"request\" value=\"([^\"]+)\"" html))
  (and m (cadr m)))
(define (query-value-of url key)
  (define m (regexp-match (format "(?:[?&])~a=([^&]+)" (regexp-quote key))
                          url))
  (and m (cadr m)))
(define (replace-param params key value)
  (for/list ([p (in-list params)])
    (if (string=? (car p) key) (cons key value) p)))
(define (remove-param params key)
  (filter (lambda (p) (not (string=? (car p) key))) params))

;; --- configuration ----------------------------------------------------

(define svc-db (fresh-db-path "signet-svc-test"))

(define fake-env
  `(("SIGNET_ISSUER" . "https://id.example.com")
    ("SIGNET_PORT" . "9111")
    ("SIGNET_DB" . ,svc-db)
    ("SIGNET_SMTP_HOST" . "smtp.resend.example")
    ("SIGNET_SMTP_USER" . "resend-user")
    ("SIGNET_SMTP_PASS" . "resend-pass")))

(define cfg
  (svc:load-config
   #:getenv (lambda (name)
              (define hit (assoc name fake-env)) (and hit (cdr hit)))))

(check-equal? (svc:config-issuer cfg) "https://id.example.com")
(check-equal? (svc:config-port cfg) 9111)


(define empty-cfg (svc:load-config #:getenv (lambda (name) #f)))
(check-equal? (svc:config-port empty-cfg) 8666)
(check-equal? (svc:config-issuer empty-cfg) "http://localhost:8666")

;; --- context: persisted signing keys survive restarts ----------------

(define sent-count 0)
(define ctx1
  (svc:make-context cfg
                     #:send (lambda args (set! sent-count (add1 sent-count)))))
(check-pred tok:keyring? (svc:context-ring ctx1))
(check-pred st:store? (svc:context-store ctx1))
;; First boot minted and persisted exactly one signing key.
(check-equal? (length (st:store-signing-keys (svc:context-store ctx1))) 1)
(define kid1 (jose:jwk-kid (first (tok:keyring-jwks (svc:context-ring ctx1)))))
;; A fresh process over the same database loads, not mints.
(define ctx2 (svc:make-context cfg #:send (lambda args (void))))
(check-equal?
 (jose:jwk-kid (first (tok:keyring-jwks (svc:context-ring ctx2)))) kid1)
(check-equal? (length (st:store-signing-keys (svc:context-store ctx2))) 1)

;; The SMTP password prefers a credentials file (systemd
;; credentials land as files) over the environment: the observable
;; path is a send intent actually reaching the mail seam.
(let* ([pass-file (make-temporary-file "signet-pass-~a.txt")]
       [file-db (fresh-db-path "signet-svc-passfile")]
       [file-cfg
        (svc:load-config
         #:getenv (lambda (name)
                    (case name
                      [("SIGNET_ISSUER") "https://id.example.com"]
                      [("SIGNET_DB") file-db]
                      [("SIGNET_SMTP_HOST") "smtp.example.com"]
                      [("SIGNET_SMTP_USER") "resend"]
                      [("SIGNET_SMTP_PASS_FILE") (path->string pass-file)]
                      [else #f])))])
  (call-with-output-file pass-file
    (lambda (o) (display "file-secret\n" o)) #:exists 'replace)
  (define file-sent 0)
  (define file-ctx
    (svc:make-context file-cfg
                      #:send (lambda args (set! file-sent (add1 file-sent)))))
  (st:store-client-add! (svc:context-store file-ctx) "app"
                        (list "https://app.example.com/cb"))
  (st:store-account-add! (svc:context-store file-ctx) "user@example.com" #f)
  (define file-form
    (html-of
     (svc:handle-authorize-get
      file-ctx `(("client_id" . "app")
                 ("redirect_uri" . "https://app.example.com/cb")
                 ("response_type" . "code")
                 ("scope" . "openid")
                 ("state" . "pf")
                 ("code_challenge" . "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
                 ("code_challenge_method" . "S256")))))
  (check-equal?
   (response-code
    (svc:handle-authorize-post
     file-ctx `(("request" . ,(request-field-of file-form))
                ("email" . "user@example.com")
                ("intent" . "send"))))
   200)
  (check-equal? file-sent 1))

;; --- adapters ---------------------------------------------------------

(check-equal?
 (svc:parse-basic-credentials
  (format "Basic ~a"
          (bytes->string/latin-1
           (base64-encode (string->bytes/utf-8 "app:s3cret")))))
 '("app" . "s3cret"))
(check-equal?
 (svc:parse-basic-credentials
  (format "Basic ~a"
          (bytes->string/latin-1
           (base64-encode (string->bytes/utf-8 "cli%2Fent:pa%3Ass")))))
 '("cli/ent" . "pa:ss"))
(check-false (svc:parse-basic-credentials "Bearer abc"))
(check-false (svc:parse-basic-credentials "Basic !!!not-base64!!!"))
(check-false (svc:parse-basic-credentials #f))
(check-false (svc:parse-basic-credentials
              (format "Basic ~a"
                      (bytes->string/latin-1
                       (base64-encode #"no-colon-inside")))))

(check-equal? (svc:parse-bearer-token "Bearer the-token") "the-token")
(check-false (svc:parse-bearer-token "Basic abc"))
(check-false (svc:parse-bearer-token #f))
(check-false (svc:parse-bearer-token "Bearer bad token spaces"))

(check-equal?
 (svc:bindings->params
  '((client_id . "app") (code . "x")))
 '(("client_id" . "app") ("code" . "x")))

;; --- handlers over a real world ---------------------------------------

(define redirect-uri "https://app.example.com/cb")
(st:store-client-add! (svc:context-store ctx1) "app" (list redirect-uri))
(define account-id
  (st:store-account-add!
   (svc:context-store ctx1) "user@example.com"
   (pw:password-hash-encode
    (pw:hash-password "correct horse" #:iterations 1000))))

(define query-params
  `(("client_id" . "app")
    ("redirect_uri" . ,redirect-uri)
    ("response_type" . "code")
    ("scope" . "openid email")
    ("state" . "st-9")
    ("nonce" . "n-7")
    ("code_challenge" . "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    ("code_challenge_method" . "S256")))

;; GET /authorize renders the login form with the signed request.
(define form-resp (svc:handle-authorize-get ctx1 query-params))
(check-equal? (response-code form-resp) 200)
(define form-html (html-of form-resp))
(check-true (string-contains? form-html "name=\"request\""))
(define signed-request (request-field-of form-html))
(check-true (and signed-request (positive? (string-length signed-request))))

;; Unknown client renders the error page.
(check-equal?
 (response-code
  (svc:handle-authorize-get
   ctx1 (replace-param query-params "client_id" "attacker")))
 400)
;; Validated redirect + bad scope redirects home with state.
(check-equal?
 (response-code
  (svc:handle-authorize-get
   ctx1 (replace-param query-params "scope" "email")))
 302)

;; POST intent=login with the right password: 302 carrying code,
;; state, and the RFC 9207 iss parameter.
(define login-resp
  (svc:handle-authorize-post
   ctx1 `(("request" . ,signed-request)
          ("email" . "user@example.com")
          ("password" . "correct horse")
          ("intent" . "login"))))
(check-equal? (response-code login-resp) 302)
(define location (header-of login-resp #"Location"))
(check-true (and location (string-prefix? location
                                          (string-append redirect-uri "?"))))
(check-true (string-contains? location "state=st-9"))
(check-true (string-contains? location "iss=https://id.example.com"))
(define code (query-value-of location "code"))
(check-true (and code (positive? (string-length code))))

;; Wrong password re-renders the form with fixed text.
(define retry-resp
  (svc:handle-authorize-post
   ctx1 `(("request" . ,signed-request)
          ("email" . "user@example.com")
          ("password" . "wrong horse")
          ("intent" . "login"))))
(check-equal? (response-code retry-resp) 200)
(check-true (string-contains? (html-of retry-resp) "notice error"))
(st:store-throttle-reset! (svc:context-store ctx1)
                          "login:user@example.com")

;; A tampered signed request is refused outright.
(check-equal?
 (response-code
  (svc:handle-authorize-post
   ctx1 `(("request" . ,(string-append (substring signed-request 0 5) "Z"
                                       (substring signed-request 6)))
          ("email" . "user@example.com")
          ("password" . "correct horse"))))
 400)

;; intent=send re-renders with the sent notice (SMTP configured, so
;; the sender exists; the network is never touched in-process here).
(define send-resp
  (svc:handle-authorize-post
   ctx1 `(("request" . ,signed-request)
          ("email" . "user@example.com")
          ("intent" . "send"))))
(check-equal? (response-code send-resp) 200)
(check-true (string-contains? (html-of send-resp) "验证码已发送"))
(check-equal? sent-count 1)

;; A failing mail relay renders the fixed send-failed notice — no
;; exception page, no internals — on the same restartable form.
(define fail-ctx
  (svc:make-context
   (svc:load-config
    #:getenv (lambda (name)
               (define hit (assoc name fake-env)) (and hit (cdr hit))))
   #:send (lambda args (raise-user-error 'smtp "501 boom"))))
(define fail-form
  (html-of
   (svc:handle-authorize-get
    fail-ctx `(("client_id" . "app")
               ("redirect_uri" . ,redirect-uri)
               ("response_type" . "code")
               ("scope" . "openid")
               ("code_challenge" . "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
               ("code_challenge_method" . "S256")))))
(define fail-resp
  (svc:handle-authorize-post
   fail-ctx `(("request" . ,(request-field-of fail-form))
              ("email" . "user@example.com")
              ("intent" . "send"))))
(check-equal? (response-code fail-resp) 200)
(check-true (string-contains? (html-of fail-resp) "验证码发送失败"))
(check-false (string-contains? (html-of fail-resp) "501"))

;; POST /token with the verifier: 200 and the full JSON body.
(define verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
(define token-resp
  (svc:handle-token
   ctx1
   `(("grant_type" . "authorization_code")
     ("client_id" . "app")
     ("code" . ,code)
     ("redirect_uri" . ,redirect-uri)
     ("code_verifier" . ,verifier))
   #f))
(check-equal? (response-code token-resp) 200)
(define token-json (json-of token-resp))
(check-equal? (hash-ref token-json 'token_type) "Bearer")
(check-true (string? (hash-ref token-json 'id_token)))
(define access-token (hash-ref token-json 'access_token))
(check-true (string? access-token))

;; Wrong grant type answers the OAuth error vocabulary.
(check-equal?
 (response-code
  (svc:handle-token
   ctx1 `(("grant_type" . "password")) #f))
 400)
(check-equal?
 (hash-ref (json-of (svc:handle-token ctx1 `(("grant_type" . "password")) #f))
           'error)
 "unsupported_grant_type")

;; Confidential client through the Basic header, no PKCE.
(st:store-client-add! (svc:context-store ctx1) "conf-app"
                      (list redirect-uri) #:secret "topsecret")
(define conf-form
  (html-of
   (svc:handle-authorize-get
    ctx1 `(("client_id" . "conf-app")
           ("redirect_uri" . ,redirect-uri)
           ("response_type" . "code")
           ("scope" . "openid")
           ("state" . "s2")))))
(define conf-login
  (svc:handle-authorize-post
   ctx1 `(("request" . ,(request-field-of conf-form))
          ("email" . "user@example.com")
          ("password" . "correct horse"))))
(check-equal? (response-code conf-login) 302)
(define conf-code (query-value-of (header-of conf-login #"Location") "code"))
(define conf-basic
  (format "Basic ~a"
          (bytes->string/latin-1
           (base64-encode (string->bytes/utf-8 "conf-app:topsecret")))))
(define conf-token-response
  (svc:handle-token
   ctx1
   `(("grant_type" . "authorization_code")
     ("code" . ,conf-code)
     ("redirect_uri" . ,redirect-uri))
   conf-basic))
(check-equal? (response-code conf-token-response) 200)
(define conf-access-token
  (hash-ref (json-of conf-token-response) 'access_token))
;; A wrong secret is a 401.
(define conf-login2
  (svc:handle-authorize-post
   ctx1 `(("request" . ,(request-field-of conf-form))
          ("email" . "user@example.com")
          ("password" . "correct horse"))))
(check-equal?
 (response-code
  (svc:handle-token
   ctx1
   `(("grant_type" . "authorization_code")
     ("code" . ,(query-value-of (header-of conf-login2 #"Location")
                                "code"))
     ("redirect_uri" . ,redirect-uri))
   (format "Basic ~a"
           (bytes->string/latin-1
            (base64-encode (string->bytes/utf-8 "conf-app:wrong"))))))
 401)

;; /userinfo with the bearer token; garbage and absence are 401.
(check-equal?
 (response-code (svc:handle-userinfo ctx1 (format "Bearer ~a" access-token)))
 200)
(check-equal? (response-code (svc:handle-userinfo ctx1 "Bearer garbage")) 401)
(check-equal? (response-code (svc:handle-userinfo ctx1 #f)) 401)
(check-equal? (hash-ref (json-of
                         (svc:handle-userinfo
                          ctx1 (format "Bearer ~a" access-token)))
                        'sub)
              (number->string account-id))

;; /introspect and /revoke over HTTP: 200 for an authorised client, 401 for
;; a bad secret, 405 for the wrong method. The Basic header carries the
;; credential here, same as /token.
(define introspected
  (svc:handle-introspect
   ctx1 `(("token" . ,conf-access-token)) conf-basic))
(check-equal? (response-code introspected) 200)
(check-equal? (hash-ref (json-of introspected) 'active) #t)
(check-equal? (hash-ref (json-of introspected) 'client_id) "conf-app")
;; A token from another client, asked about with conf-app's credential:
;; indistinguishable from a token that never existed.
(check-equal?
 (response-code (svc:handle-introspect ctx1 `(("token" . ,access-token)) conf-basic))
 200)
(check-equal?
 (hash-ref (json-of (svc:handle-introspect ctx1 `(("token" . ,access-token))
                                          conf-basic))
           'active)
 #f)
(check-equal?
 (response-code (svc:handle-introspect ctx1 `(("token" . "nope")) conf-basic))
 200)
(check-equal?
 (hash-ref (json-of (svc:handle-introspect ctx1 `(("token" . "nope")) conf-basic))
           'active)
 #f)
(check-equal?
 (response-code
  (svc:handle-introspect
   ctx1 `(("token" . ,conf-access-token))
   (format "Basic ~a"
           (bytes->string/latin-1
            (base64-encode (string->bytes/utf-8 "conf-app:wrong"))))))
 401)
;; Revocation answers an empty document, is idempotent, and the revoked
;; bearer stops working.
(check-equal?
 (response-code (svc:handle-revoke ctx1 `(("token" . "nothing")) conf-basic))
 200)
(check-equal?
 (response-code
  (svc:handle-revoke ctx1 `(("token" . ,conf-access-token)) conf-basic))
 200)
(check-equal?
 (response-code
  (svc:handle-revoke ctx1 `(("token" . ,conf-access-token)) conf-basic))
 200)
(check-equal?
 (response-code
  (svc:handle-userinfo ctx1 (format "Bearer ~a" conf-access-token)))
 401)
(check-equal?
 (response-code
  (svc:route ctx1
             (make-request #"GET" (string->url "https://id/introspect") '()
                           (delay '()) #f "127.0.0.1" 80 "127.0.0.1")))
 405)

;; Discovery and JWKS documents answer over HTTP.
(check-equal? (response-code (svc:handle-discovery ctx1)) 200)
(check-equal? (hash-ref (json-of (svc:handle-discovery ctx1)) 'issuer)
              "https://id.example.com")
(check-equal? (response-code (svc:handle-jwks ctx1)) 200)
(define jwks-json (json-of (svc:handle-jwks ctx1)))
(check-equal? (length (hash-ref jwks-json 'keys)) 1)
(check-equal? (hash-ref (first (hash-ref jwks-json 'keys)) 'kty) "OKP")

;; Routing: unknown paths are 404, GET /token is refused.
(check-equal?
 (response-code
  (svc:route ctx1
             (make-request #"GET" (string->url "https://id/nope") '()
                           (delay '()) #f "127.0.0.1" 80 "127.0.0.1")))
 404)
(check-equal?
 (response-code
  (svc:route ctx1
             (make-request #"GET" (string->url "https://id/token") '()
                           (delay '()) #f "127.0.0.1" 80 "127.0.0.1")))
 400)
;; GET /authorize through the router renders the same form (the
;; bindings promise carries what the real server parses from the
;; query string).
(define authorize-query-bindings
  (delay
    (list
     (make-binding:form #"client_id" #"app")
     (make-binding:form #"redirect_uri" #"https://app.example.com/cb")
     (make-binding:form #"response_type" #"code")
     (make-binding:form #"scope" #"openid")
     (make-binding:form #"state" #"rt")
     (make-binding:form
      #"code_challenge" #"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
     (make-binding:form #"code_challenge_method" #"S256"))))
(check-equal?
 (response-code
  (svc:route ctx1
             (make-request
              #"GET" (string->url "https://id/authorize")
              '() authorize-query-bindings #f "127.0.0.1" 80 "127.0.0.1")))
 200)

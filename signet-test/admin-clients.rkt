#lang racket/base

;; The console's client administration: add, rotate, delete. Each action
;; is driven through handle-admin-action with a real admin session, so the
;; CSRF check, the audit trail and the notice vocabulary are all exercised
;; the way the browser reaches them. The store assertions cover what the
;; redirect cannot show: the hash that rests on disk, and the tokens a
;; deleted client can no longer spend.

(require rackunit racket/string racket/list
         web-server/http
         (prefix-in svc: "../signet/service.rkt")
         (prefix-in st: "../signet/store.rkt")
         (prefix-in ad: "../signet/admin.rkt")
         "../signet/private/tmp.rkt")

;; --- harness ----------------------------------------------------------

(define (body-bytes resp)
  (define o (open-output-bytes))
  ((response-output resp) o)
  (get-output-bytes o))

(define (html-of resp) (bytes->string/utf-8 (body-bytes resp)))

(define (header-of resp name)
  (define hd
    (findf (lambda (h)
             (string-ci=? (bytes->string/latin-1 (header-field h)) name))
           (response-headers resp)))
  (and hd (bytes->string/utf-8 (header-value hd))))

(define db (fresh-db-path "signet-admin-clients"))

(define ctx
  (svc:make-context (svc:load-config
                     #:getenv (lambda (name)
                                (case name
                                  [("SIGNET_ISSUER") "https://id.example.com"]
                                  [("SIGNET_DB") db]
                                  [else #f])))
                    #:send (lambda args (void))))

(define store (svc:context-store ctx))
(define admin-id (st:store-account-add! store "owner@example.com" #f))
(st:store-account-set-admin! store admin-id #t)
(define-values (session-token csrf) (ad:admin-session-open! store admin-id))
(define cookie (format "signet_admin=~a" session-token))

(define (act #:csrf [csrf-token csrf] . pairs)
  (svc:handle-admin-action ctx pairs #:cookie cookie))

;; The secret page carries the value inside a <p class="code"> block; pull
;; it back out to compare against what the store hashed.
(define (secret-of resp)
  (define html (html-of resp))
  (define m (regexp-match #px"client_secret</p><p class=\"code\">([^<]+)</p>" html))
  (and m (cadr m)))

(define (notice-of resp) (header-of resp "Location"))

;; The outside signal that a secret works: a machine token request in that
;; client's name. Nothing reaches into the store's hash to decide.
(define (secret-accepted? client-id secret #:scope [scope "email"])
  (define resp
    (svc:handle-token ctx
                      (list (cons "grant_type" "client_credentials")
                            (cons "client_id" client-id)
                            (cons "client_secret" secret)
                            (cons "scope" scope))
                      #f))
  (= 200 (response-code resp)))

(define (audit-kinds)
  (for/list ([e (in-list (st:store-audit-list store))])
    (st:audit-event-kind e)))

;; --- adding a confidential client -------------------------------------

(define added
  (act (cons "csrf" csrf) (cons "action" "client-add")
       (cons "client_id" "publy") (cons "scope" "openid email")
       (cons "redirect_uris" "https://publy.example.com/cb https://publy.example.com/alt")
       (cons "secret_mode" "generate")))

;; A fresh secret comes back as a page, never as a redirect query.
(check-false (notice-of added))
(check-equal? (response-code added) 200)
(define publy-secret (secret-of added))
(check-true (string? publy-secret))
(check-equal? (string-length publy-secret) 43)
(check-true (string-contains? (html-of added) "publy"))
(check-true (string-contains? (html-of added) "只显示这一次"))

;; The plaintext is nowhere except that page.
(check-false (regexp-match? #px"client_secret</p>"
                            (html-of (svc:handle-admin-get ctx '() #:cookie cookie))))

(define publy (st:store-client-lookup store "publy"))
(check-true (st:client? publy))
(check-equal? (st:client-scope publy) "openid email")
(check-equal? (st:client-redirect-uris publy)
              (list "https://publy.example.com/cb" "https://publy.example.com/alt"))
(check-true (and (st:client-secret-hash publy) #t))
(check-true (and (member "admin-client-add" (audit-kinds)) #t))

;; The new secret actually authenticates, which is the only proof the hash
;; and the plaintext agree.
(check-true (secret-accepted? "publy" publy-secret))
(check-false (secret-accepted? "publy" "not-the-secret"))

;; --- the console lists what was added ---------------------------------

(define console (html-of (svc:handle-admin-get ctx '() #:cookie cookie)))
(check-true (string-contains? console "openid email"))
(check-true (string-contains? console "新增客户端"))
(check-true (string-contains? console "client-rotate"))
(check-true (string-contains? console "client-delete"))

;; --- rotating ---------------------------------------------------------

(define rotated
  (act (cons "csrf" csrf) (cons "action" "client-rotate")
       (cons "client_id" "publy")))
(define publy-secret-2 (secret-of rotated))
(check-true (string? publy-secret-2))
(check-not-equal? publy-secret-2 publy-secret)
(check-true (secret-accepted? "publy" publy-secret-2))
(check-false (secret-accepted? "publy" publy-secret))
(check-true (and (member "admin-client-rotate" (audit-kinds)) #t))

;; --- rotation of a client that does not exist -------------------------

(define missing (act (cons "csrf" csrf) (cons "action" "client-rotate")
                     (cons "client_id" "nosuch")))
(check-equal? (notice-of missing) "/admin?n=client-missing")

;; --- refusals ---------------------------------------------------------

(check-equal? (notice-of
               (act (cons "csrf" csrf) (cons "action" "client-add")
                    (cons "client_id" "publy") (cons "scope" "openid")))
              "/admin?n=client-exists")

(check-equal? (notice-of
               (act (cons "csrf" csrf) (cons "action" "client-add")
                    (cons "client_id" "spaced id") (cons "scope" "openid")))
              "/admin?n=client-bad")

;; An empty allowlist would mean "no scope is ever grantable"; refuse it
;; rather than store a client that can never do anything.
(check-equal? (notice-of
               (act (cons "csrf" csrf) (cons "action" "client-add")
                    (cons "client_id" "empty-scope") (cons "scope" "   ")))
              "/admin?n=client-bad")

;; A public client with no redirect_uri can never complete an authorize
;; round-trip; that is a configuration mistake, not a valid client.
(check-equal? (notice-of
               (act (cons "csrf" csrf) (cons "action" "client-add")
                    (cons "client_id" "public-bad") (cons "scope" "openid")
                    (cons "secret_mode" "public")))
              "/admin?n=client-bad")

;; A missing session is a login prompt, not an action.
(check-equal? (response-code
               (svc:handle-admin-action ctx
                                        (list (cons "action" "client-delete")
                                              (cons "client_id" "publy")
                                              (cons "confirm" "delete"))))
              200)
(check-true (st:client? (st:store-client-lookup store "publy")))

;; A wrong CSRF token is refused and changes nothing.
(check-true
 (let ([resp (act #:csrf "0" (cons "csrf" "0")
                  (cons "action" "client-rotate") (cons "client_id" "publy"))])
   (and (not (notice-of resp)) (not (secret-of resp)))))
(check-true (secret-accepted? "publy" publy-secret-2))

;; --- public client ----------------------------------------------------

(define public-add
  (act (cons "csrf" csrf) (cons "action" "client-add")
       (cons "client_id" "reader") (cons "scope" "openid")
       (cons "redirect_uris" "https://reader.example.com/cb")
       (cons "secret_mode" "public")))
(check-equal? (notice-of public-add) "/admin?n=client-added")
(check-false (st:client-secret-hash (st:store-client-lookup store "reader")))

;; A public client must not be able to run client_credentials: there is no
;; secret to hold it to, and RFC 6749 section 4.4 requires confidentiality.
(check-false (secret-accepted? "reader" "any" #:scope "openid"))

;; --- an allowlist of several scopes survives the round trip -----------

(define multi
  (act (cons "csrf" csrf) (cons "action" "client-add")
       (cons "client_id" "reports") (cons "scope" "  reports:read   reports:write ")
       (cons "secret_mode" "generate")))
(check-true (string? (secret-of multi)))
(check-equal? (st:client-scope (st:store-client-lookup store "reports"))
              "reports:read reports:write")

;; --- deleting sweeps the credentials ---------------------------------

;; Give the reports client something to spend before deleting it.
(st:store-access-token-add! store "hash-a" #f "reports" "reports:read"
                            (+ (current-seconds) 3600))
(st:store-refresh-token-add! store "hash-r" "fam-1" 1 "reports" "openid"
                             (+ (current-seconds) 3600))
(st:store-auth-code-add! store 1 "reports" "https://reader.example.com/cb"
                         "openid" #f "chal" "S256" (current-seconds)
                         (+ (current-seconds) 300) "hash-c")

(check-equal? (notice-of
               (act (cons "csrf" csrf) (cons "action" "client-delete")
                    (cons "client_id" "reports")))
              "/admin?n=confirm")
(check-true (st:client? (st:store-client-lookup store "reports")))

(check-equal? (notice-of
               (act (cons "csrf" csrf) (cons "action" "client-delete")
                    (cons "client_id" "reports") (cons "confirm" "delete")))
              "/admin?n=client-deleted")
(check-false (st:store-client-lookup store "reports"))

;; No code, no bearer token, and the refresh row is revoked rather than
;; deleted so a later replay still trips the family detector.
(check-false (st:store-auth-code-consume! store "hash-c" "reports" (current-seconds)))
(check-false (st:store-access-token-lookup store "hash-a" (current-seconds)))
(define refresh (st:store-refresh-token-lookup store "hash-r" (current-seconds)))
(check-true (st:refresh-token? refresh))
(check-true (st:refresh-token-revoked? refresh))
(check-true (and (member "admin-client-delete" (audit-kinds)) #t))

;; A deleted client cannot start an authorize round-trip.
(define after-delete
  (html-of (svc:handle-authorize-get
            ctx `(("client_id" . "reports")
                  ("redirect_uri" . "https://reader.example.com/cb")
                  ("response_type" . "code")
                  ("scope" . "openid")))))
(check-true (string-contains? after-delete "client"))

;; --- store primitives on their own ------------------------------------

(st:store-client-add! store "plain" (list "https://plain.example.com/cb"))
(check-false (st:client-secret-hash (st:store-client-lookup store "plain")))
(check-equal? (st:store-client-set-secret! store "plain" "s3cret") 1)
(check-true (secret-accepted? "plain" "s3cret" #:scope "openid"))
(check-equal? (st:store-client-set-secret! store "plain" #f) 1)
(check-false (st:client-secret-hash (st:store-client-lookup store "plain")))
(check-equal? (st:store-client-set-secret! store "ghost" "x") 0)
(check-equal? (st:store-client-set-scope! store "plain" "openid email") 1)
(check-equal? (st:client-scope (st:store-client-lookup store "plain")) "openid email")
(st:store-client-delete! store "plain")
(check-false (st:store-client-lookup store "plain"))

;; The console renders with an empty client table without crashing.
(define bare-db (fresh-db-path "signet-admin-empty"))
(define bare-ctx
  (svc:make-context (svc:load-config
                     #:getenv (lambda (name)
                                (case name
                                  [("SIGNET_DB") bare-db]
                                  [("SIGNET_ISSUER") "https://id.example.com"]
                                  [else #f])))
                    #:send (lambda args (void))))
(define bare-store (svc:context-store bare-ctx))
(define bare-id (st:store-account-add! bare-store "solo@example.com" #f))
(st:store-account-set-admin! bare-store bare-id #t)
(define-values (bare-token bare-csrf) (ad:admin-session-open! bare-store bare-id))
(check-true (string-contains?
             (html-of (svc:handle-admin-get bare-ctx '()
                                            #:cookie (format "signet_admin=~a" bare-token)))
             "暂无客户端。"))

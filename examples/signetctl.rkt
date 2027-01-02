#lang racket/base

;; signetctl: store administration without SQL. Goes through the
;; library's own store, password and code APIs so policy (hashing
;; parameters, lowercasing, secret hashing, send throttling) lives in
;; exactly one place. Flags are `--name` or `--name=value` and may follow
;; the action in any order; the database path is positional and first, so
;; the command composes with a shell alias or a systemd timer.
;;
;;   racket examples/signetctl.rkt <db> <action> [args] [flags]
;;
;; Accounts
;;   add-account <email> [<password> | --no-password] [--verified]
;;   set-password <email> <password>
;;   set-email <email> <new-email>
;;   verify-email <email>
;;   disable <email>          enable <email>
;;   set-admin <email> <on|off>
;;   delete-account <email> --yes
;;   list-accounts
;;   issue-code <email> <signup|reset|login> [--print]
;; Clients
;;   add-client <id> <secret-or--> <redirect-uri> ... [--scope="a b"]
;;   list-clients
;; Keys
;;   rotate-keyring
;;   list-keys
;;   retire-key <kid> --yes
;; Audit
;;   audit-query [--kind=<kind>] [--email=<address>] [--limit=<n>]
;;
;; Every mutating action writes an `admin-*` audit row: the database is
;; the only place that knows who changed what, and the runbook leans on
;; it after an incident.

(require racket/cmdline racket/date racket/list racket/string racket/random
         (prefix-in jose: jose)
         (prefix-in code: signet/codes)
         (prefix-in mail: signet/mail)
         (prefix-in svc: signet/service)
         signet/password
         signet/store
         signet/tokens)

(define (is-flag? s) (string-prefix? s "--"))

(define (positionals args)
  (for/list ([a (in-list args)] #:unless (is-flag? a)) a))

(define (flags args)
  (for/list ([a (in-list args)] #:when (is-flag? a)) a))

(define (has-flag? flag-list name)
  (and (for/or ([f (in-list flag-list)])
         (or (string=? f name) (string-prefix? f (string-append name "="))))
       #t))

(define (flag-value flag-list name)
  (define prefix (string-append name "="))
  (for/or ([f (in-list flag-list)])
    (and (string-prefix? f prefix) (substring f (string-length prefix)))))

;; One CSV field: quote when the value could break a column
;; (comma, quote, newline), which is exactly what audit details can hold.
(define (csv-field value)
  (define s (if value (format "~a" value) ""))
  (if (regexp-match? #px"[,\"\r\n]" s)
      (string-append "\"" (string-replace s "\"" "\"\"") "\"")
      s))

;; Local-time stamps: an operator reading a runbook wants the clock on
;; the wall next to them, not epoch seconds.
(define (pad2 n) (if (< n 10) (string-append "0" (number->string n))
                     (number->string n)))

(define (stamp secs)
  (define d (seconds->date secs #f))
  (format "~a-~a-~a ~a:~a:~a"
          (date-year d) (pad2 (date-month d)) (pad2 (date-day d))
          (pad2 (date-hour d)) (pad2 (date-minute d)) (pad2 (date-second d))))

(define (usage)
  (eprintf "usage: signetctl <db> <action> [args] [flags]\n")
  (eprintf "actions: add-account set-password set-email verify-email disable enable\n")
  (eprintf "         set-admin delete-account list-accounts issue-code\n")
  (eprintf "         add-client list-clients rotate-keyring list-keys retire-key\n")
  (eprintf "         audit-query\n"))

;; main only: `raco test` walks this file but must not run the CLI.
(module+ main
  (command-line
   #:program "signetctl"
   #:args (db action . args)
   (define st (open-store! db))
   (define pos (positionals args))
   (define flg (flags args))
   (define (need n)
     (unless ((length pos) . >= . n)
       (raise-user-error 'signetctl "action ~a needs ~a argument(s)" action n)))
   (define (account-or-die email)
     (define a (store-account-by-email st email))
     (unless a (raise-user-error 'signetctl "no such account: ~a" email))
     a)
   (define (confirm-flag what)
     (unless (has-flag? flg "--yes")
       (raise-user-error 'signetctl
                         "~a is destructive; pass --yes when you mean it" what)))
   (case (string->symbol action)
     ;; --- accounts ----------------------------------------------------
     [(add-client)
      ;; add-client <id> <secret-or-minus> <redirect-uri> ... [--scope="a b"]
      ;; ("-" registers a public client: PKCE mandatory at the endpoint)
      ;; --scope is the allowlist; a machine caller can only ask within it.
      (need 3)
      (define id (first pos))
      (define secret (second pos))
      (define uris (rest (rest pos)))
      (define allowed (or (flag-value flg "--scope") "openid"))
      (store-client-add! st id uris
                         #:secret (and (not (string=? secret "-")) secret)
                         #:scope allowed)
      (store-audit-add! st "admin-add-client" #f id)
      (printf "client ~a added (~a redirect uri~a, scope ~a)~n"
              id (length uris) (if (= 1 (length uris)) "" "s") allowed)]
     [(list-clients)
      (printf "~a\t~a\t~a\t~a~n" "client_id" "secret" "scope" "redirect_uris")
      (for ([c (in-list (store-client-list st))])
        (printf "~a\t~a\t~a\t~a~n"
                (client-id c)
                (if (client-secret-hash c) "hashed" "public")
                (client-scope c)
                (string-join (client-redirect-uris c) " ")))]
     [(add-account)
      (need 1)
      (define email (first pos))
      (define password
        (cond
          [(has-flag? flg "--no-password") #f]
          [(>= (length pos) 2) (second pos)]
          [else (raise-user-error
                 'signetctl
                 "pass the password as the second argument, or --no-password")]))
      (define hash (and password (password-hash-encode (hash-password password))))
      (define id (store-account-add! st email hash))
      (when (has-flag? flg "--verified")
        (store-account-set-email-verified! st id))
      (store-audit-add! st "admin-add-account" id email)
      (printf "account ~a added (id ~a)~n" email id)]
     [(list-accounts)
      (printf "~a\t~a\t~a\t~a\t~a\t~a~n"
              "id" "email" "verified" "disabled" "admin" "password")
      (for ([a (in-list (store-account-list st))])
        (printf "~a\t~a\t~a\t~a\t~a\t~a~n"
                (account-id a) (account-email a)
                (if (account-email-verified? a) "yes" "no")
                (if (account-disabled? a) "yes" "no")
                (if (account-admin? a) "yes" "no")
                (if (account-password-hash a) "set" "-")))]
     ;; set-admin <email> on|off: the console's only authorization flag,
     ;; settable here and nowhere else.
     [(set-admin) (need 2)
      (define a (account-or-die (first pos)))
      (define on?
        (case (string->symbol (second pos))
          [(on) #t]
          [(off) #f]
          [else (raise-user-error 'signetctl "set-admin takes on or off")]))
      (store-account-set-admin! st (account-id a) on?)
      (store-audit-add! st (if on? "admin-grant" "admin-revoke")
                        (account-id a) (account-email a))
      (printf "account ~a is ~a an admin~n"
              (account-email a) (if on? "now" "no longer"))]
     [(set-password) (need 2)
      (define a (account-or-die (first pos)))
      (store-account-set-password-hash!
       st (account-id a)
       (password-hash-encode (hash-password (second pos))))
      (store-audit-add! st "admin-set-password" (account-id a) #f)
      (printf "password set for ~a~n" (first pos))]
     [(verify-email) (need 1)
      (define a (account-or-die (first pos)))
      (store-account-set-email-verified! st (account-id a))
      (store-audit-add! st "admin-verify-email" (account-id a) #f)
      (printf "~a verified~n" (first pos))]
     [(set-email) (need 2)
      (define a (account-or-die (first pos)))
      (define old-email (account-email a))
      (store-account-set-email! st (account-id a) (second pos))
      (store-audit-add! st "admin-set-email" (account-id a)
                        (string-append old-email " -> " (second pos)))
      (printf "~a -> ~a~n" old-email (second pos))]
     [(disable) (need 1)
      (define a (account-or-die (first pos)))
      (store-account-set-disabled! st (account-id a) #t)
      (store-audit-add! st "admin-disable" (account-id a) #f)
      (printf "~a disabled~n" (first pos))]
     [(enable) (need 1)
      (define a (account-or-die (first pos)))
      (store-account-set-disabled! st (account-id a) #f)
      (store-audit-add! st "admin-enable" (account-id a) #f)
      (printf "~a enabled~n" (first pos))]
     [(delete-account) (need 1)
      (define a (account-or-die (first pos)))
      (confirm-flag "delete-account")
      (store-account-delete! st (account-id a))
      (store-audit-add! st "admin-delete-account" #f (first pos))
      (printf "~a deleted (codes and tokens removed; audit kept)~n" (first pos))]
     ;; --- codes -------------------------------------------------------
     [(issue-code) (need 2)
      (define a (account-or-die (first pos)))
      (define purpose (second pos))
      (unless (member purpose '("signup" "reset" "login"))
        (raise-user-error 'signetctl
                          "purpose must be signup, reset or login: ~a" purpose))
      (define print-mode? (has-flag? flg "--print"))
      (define sender (and (not print-mode?) (svc:config-mail-sender (svc:load-config))))
      (when (and (not print-mode?) (not sender))
        (raise-user-error
         'signetctl
         "SMTP is not configured (SIGNET_SMTP_*); pass --print to read the code here"))
      (define label
        (case (string->symbol purpose)
          [(signup) "注册"] [(reset) "密码重置"] [else "登录"]))
      (define-values (code sends)
        (code:issue-code!
         st (account-id a) purpose
         (lambda (code)
           (cond
             [print-mode? (printf "code: ~a~n" code)]
             [else
              (mail:send-code-email
               sender (account-email a)
               (string-append label "验证码")
               (string-append "您的" label "验证码是 " code "，5 分钟内有效。\n\n"
                              "如非本人操作，请忽略本邮件。"))]))))
      (store-audit-add! st "admin-issue-code" (account-id a)
                        (if print-mode? (string-append purpose " (printed)") purpose))
      (cond
        [code
         (printf "~a code for ~a: ~a (send ~a of ~a this hour)~n"
                 purpose (account-email a)
                 (if print-mode? "printed above" "mailed")
                 sends code:code-sends-per-hour)]
        [else
         (eprintf "not sent: the hourly send limit (~a) is reached; \
                   wait for the window to turn over\n"
                  code:code-sends-per-hour)])]
     ;; --- signing keys ------------------------------------------------
     [(rotate-keyring)
      ;; The seed is drawn here, not inside make-signet-key: rotation has
      ;; to persist what it created, and the struct carries only the
      ;; derived keypair.
      (define seed (crypto-random-bytes 32))
      (define k (make-signet-key #:seed seed))
      (store-signing-key-add! st (signet-key-kid k)
                              (jose:base64url-encode seed))
      (store-audit-add! st "admin-rotate-key" #f (signet-key-kid k))
      (printf "key ~a added; it signs after the next service restart~n"
              (signet-key-kid k))
      (printf "keys now: ~a (older keys keep verifying until retired)~n"
              (length (store-signing-key-list st)))]
     [(list-keys)
      (define keys (store-signing-key-list st))
      (printf "~a\t~a\t~a~n" "kid" "created" "role")
      (for ([k (in-list keys)])
        (printf "~a\t~a\t~a~n" (car k) (stamp (cdr k))
                (if (eq? k (first keys)) "signing" "verifying")))]
     [(retire-key) (need 1)
      (define kid (first pos))
      (define keys (store-signing-key-list st))
      (unless (member kid (map car keys))
        (raise-user-error 'signetctl "no such key: ~a" kid))
      (when (equal? kid (caar keys))
        (raise-user-error
         'signetctl
         "~a is the signing key; rotate, restart the service, then retire it" kid))
      (when (<= (length keys) 1)
        (raise-user-error 'signetctl "refusing to retire the last signing key"))
      (confirm-flag "retire-key")
      (store-signing-key-retire! st kid)
      (store-audit-add! st "admin-retire-key" #f kid)
      (printf "key ~a retired (tokens it signed no longer validate)~n" kid)]
     ;; --- audit -------------------------------------------------------
     [(audit-query)
      (define kind (flag-value flg "--kind"))
      (define email (flag-value flg "--email"))
      (define limit (string->number (or (flag-value flg "--limit") "200")))
      (define account-id (and email (account-id (account-or-die email))))
      (printf "~a,~a,~a,~a~n" "at" "kind" "account_id" "detail")
      (for ([e (in-list (store-audit-list st #:kind kind #:account-id account-id
                                          #:limit limit))])
        (printf "~a,~a,~a,~a~n"
                (csv-field (stamp (audit-event-at e)))
                (csv-field (audit-event-kind e))
                (csv-field (audit-event-account-id e))
                (csv-field (audit-event-detail e))))]
     [else (usage)
           (raise-user-error 'signetctl "unknown action: ~a" action)])))

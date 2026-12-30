#lang racket/base

;; signetctl: store administration without SQL. Goes through the
;; library's own store and password APIs so policy (hashing
;; parameters, lowercasing, secret hashing) lives in exactly one
;; place. Usage:
;;
;;   racket examples/signetctl.rkt <db> add-client <id> <secret-or--> <redirect-uri>...
;;   racket examples/signetctl.rkt <db> add-account <email> <password>
;;   racket examples/signetctl.rkt <db> set-password <email> <password>
;;   racket examples/signetctl.rkt <db> verify-email <email>
;;   racket examples/signetctl.rkt <db> disable <email>
;;   racket examples/signetctl.rkt <db> enable <email>
;;   racket examples/signetctl.rkt <db> list-clients

(require racket/list
         signet/store
         signet/password)

;; main only: `raco test` walks this file but must not run the CLI.
(module+ main
  (require racket/cmdline)
  (command-line
 #:program "signetctl"
 #:args (db action . args)
 (define st (open-store! db))
 (define (need [n 1])
   (unless ((length args) . >= . n)
     (raise-user-error 'signetctl "action ~a needs ~a argument(s)" action n)))
 (define (account-or-die email)
   (define a (store-account-by-email st email))
   (unless a (raise-user-error 'signetctl "no such account: ~a" email))
   a)
 (case (string->symbol action)
   [(add-client)
    ;; add-client <id> <secret-or-minus> <redirect-uri> ...
    ;; ("-" registers a public client: PKCE mandatory at the endpoint)
    (need 3)
    (define id (first args))
    (define secret (second args))
    (define uris (rest (rest args)))
    (store-client-add! st id uris
                       #:secret (and (not (string=? secret "-")) secret))
    (printf "client ~a added (~a redirect uri~a)~n"
            id (length uris) (if (= 1 (length uris)) "" "s"))]
   [(add-account)
    (need 2)
    (define id
      (store-account-add! st (first args)
                          (password-hash-encode
                           (hash-password (second args)))))
    (printf "account ~a added (id ~a)~n" (first args) id)]
   [(set-password)
    (need 2)
    (store-account-set-password-hash!
     st (account-id (account-or-die (first args)))
     (password-hash-encode (hash-password (second args))))
    (printf "password set for ~a~n" (first args))]
   [(verify-email)
    (need 1)
    (store-account-set-email-verified! st (account-id (account-or-die (first args))))
    (printf "~a verified~n" (first args))]
   [(disable) (need 1)
    (store-account-set-disabled! st (account-id (account-or-die (first args))) #t)
    (printf "~a disabled~n" (first args))]
   [(enable) (need 1)
    (store-account-set-disabled! st (account-id (account-or-die (first args))) #f)
    (printf "~a enabled~n" (first args))]
   [(list-clients)
    (printf "signetctl: listing needs a store iteration API; use sqlite3 for now~n")]
   [else (raise-user-error 'signetctl "unknown action: ~a" action)])))

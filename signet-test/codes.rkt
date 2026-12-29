#lang racket/base

;; Verification-code lifecycle: issue stores a hash and hands the
;; plaintext to the mailer once; checks burn single-use; expiry and
;; wrong codes fail; sending throttles after the hourly allowance.
;; Phases reset the send throttle: each phase pins one behavior, the
;; throttle phase pins throttling.

(require rackunit racket/list
         (prefix-in c: "../signet/codes.rkt")
         (prefix-in s: "../signet/store.rkt"))

(for ([f (in-list '("/tmp/signet-codes-test.db"
                    "/tmp/signet-codes-test.db-wal"
                    "/tmp/signet-codes-test.db-shm"))])
  (with-handlers ([exn:fail? (lambda (e) (void))]) (delete-file f)))
(define st (s:open-store! "/tmp/signet-codes-test.db"))
(define id (s:store-account-add! st "codes@example.com" "h"))
(define throttle-key (format "code:~a" id))
(define (reset-throttle!) (s:store-throttle-reset! st throttle-key))

(define sent '())
(define (mailer code) (set! sent (cons code sent)))

;; Round trip: issue, mail, check, single-use.
(reset-throttle!)
(define-values (code1 sends1) (c:issue-code! st id "signup" mailer #:now 1000))
(check-true (and code1 (regexp-match? #px"^[1-9][0-9]{5}$" code1)))
(check-equal? sent (list code1))
(check-equal? sends1 1)
(check-true (c:check-code! st id "signup" code1 #:now 1100))
(check-false (c:check-code! st id "signup" code1 #:now 1101))

;; Wrong code fails; the right one still works afterwards.
(reset-throttle!)
(define-values (code2 _) (c:issue-code! st id "signup" mailer #:now 5000))
(check-false (c:check-code! st id "signup" "000000" #:now 5001))
(check-true (c:check-code! st id "signup" code2 #:now 5100))

;; Expiry: exactly at ttl still valid, one second past is not.
(reset-throttle!)
(define-values (code3 __) (c:issue-code! st id "signup" mailer #:now 9000))
(check-true (c:check-code! st id "signup" code3 #:now 9000))
(reset-throttle!)
(define-values (code3b ___) (c:issue-code! st id "signup" mailer #:now 9000))
(check-false (c:check-code! st id "signup" code3b #:now (+ 9000 c:code-ttl-seconds 1)))

;; Purpose separation.
(reset-throttle!)
(define-values (code4 ____) (c:issue-code! st id "reset" mailer #:now 20000))
(check-false (c:check-code! st id "signup" code4 #:now 20001))
(check-true (c:check-code! st id "reset" code4 #:now 20001))

;; Throttle: allowance per rolling hour, then refusal without mailing.
(reset-throttle!)
(define mailed-before (length sent))
(define results
  (for/list ([i (in-range 5)])
    (define-values (code sends)
      (c:issue-code! st id "signup" mailer #:now (+ 30000 i)))
    (list code sends)))
(define issued (filter car results))
(check-equal? (length issued) c:code-sends-per-hour)
(check-equal? (length sent) (+ mailed-before c:code-sends-per-hour))
;; The first refused draw reports sends beyond the allowance.
(check-true (> (second (fourth results)) c:code-sends-per-hour))

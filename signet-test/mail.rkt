#lang racket/base

;; Mail module: the send seam carries every connection parameter and
;; the composed message; production never overrides it, tests always
;; do. No test opens a socket.

(require rackunit racket/list
         (prefix-in m: "../signet/mail.rkt"))

(define calls '())
(define (fake-send host port user pass hostname
                   from-address from-display to subject body)
  (set! calls (cons (list host port user pass hostname
                          from-address from-display to subject body)
                    calls))
  'sent)

(define sender (m:make-mail-sender "smtp.resend.example" 465 "resend" "key-1"
                                   #:hostname "id.example.com"
                                   #:from-address "no-reply@notify.example.com"
                                   #:from-name "Publy 账号"))
(check-true (m:mail-sender? sender))
(check-false (m:mail-sender? "nope"))

(check-equal?
 (m:send-code-email sender "user@example.com" "登录验证码" "123456"
                    #:send fake-send)
 'sent)
(define call (first calls))
(check-equal? (first call) "smtp.resend.example")
(check-equal? (second call) 465)
(check-equal? (third call) "resend")
(check-equal? (list-ref call 4) "id.example.com")
;; The envelope sender is the bare verified-domain address — never the
;; relay username (that was the 501 Bad sender address syntax bug).
(check-equal? (list-ref call 5) "no-reply@notify.example.com")
(check-equal? (list-ref call 6) "Publy 账号")
(check-equal? (list-ref call 7) "user@example.com")
(check-equal? (list-ref call 8) "登录验证码")
(check-equal? (list-ref call 9) "123456")
(check-equal? (length calls) 1)

;; Second send appends, order preserved.
(m:send-code-email sender "other@example.com" "登录验证码" "654321"
                   #:send fake-send)
(check-equal?
 (first calls)
 '("smtp.resend.example" 465 "resend" "key-1" "id.example.com"
   "no-reply@notify.example.com" "Publy 账号"
   "other@example.com" "登录验证码" "654321"))

;; Defaults: without explicit keywords the username serves as the
;; address (fine when the username IS an address) and the display
;; name falls back to the service brand.
(define default-sender
  (m:make-mail-sender "smtp.example.com" 465 "bot@example.com" "secret"))
(define seam-args
  (m:send-code-email default-sender "x@example.com" "s" "b"
                     #:send (lambda args args)))
(check-equal? (list-ref seam-args 5) "bot@example.com")
(check-equal? (list-ref seam-args 6) "signet")

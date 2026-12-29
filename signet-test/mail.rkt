#lang racket/base

;; Mail module: the send seam carries every connection parameter and
;; the composed message; production never overrides it, tests always
;; do. No test opens a socket.

(require rackunit racket/list
         (prefix-in m: "../signet/mail.rkt"))

(define calls '())
(define (fake-send host port user pass hostname from to subject body)
  (set! calls (cons (list host port user pass hostname from to subject body) calls))
  'sent)

(define sender (m:make-mail-sender "smtp.resend.example" 465 "resend" "key-1"
                                   #:hostname "id.example.com"))
(check-true (m:mail-sender? sender))
(check-false (m:mail-sender? "nope"))

(check-equal?
 (m:send-code-email sender "user@example.com" "Your code" "123456"
                    #:send fake-send)
 'sent)
(define call (first calls))
(check-equal? (first call) "smtp.resend.example")
(check-equal? (second call) 465)
(check-equal? (third call) "resend")
(check-equal? (list-ref call 4) "id.example.com")
(check-equal? (list-ref call 5) "signet <resend>")
(check-equal? (list-ref call 6) "user@example.com")
(check-equal? (list-ref call 7) "Your code")
(check-equal? (list-ref call 8) "123456")
(check-equal? (length calls) 1)

;; Second send appends, order preserved.
(m:send-code-email sender "other@example.com" "Code" "654321"
                   #:send fake-send)
(check-equal? (first calls) '("smtp.resend.example" 465 "resend" "key-1"
                               "id.example.com" "signet <resend>"
                               "other@example.com" "Code" "654321"))

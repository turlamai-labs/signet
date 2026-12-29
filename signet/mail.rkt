#lang racket/base

;; Outbound mail through the family Resend SMTP relay (implicit TLS
;; on 465). The sender is a value built from explicit connection
;; parameters; nothing connects at module load, and tests inject
;; their own transport through the send seam. Messages are plain
;; UTF-8 text with a single subject — verification codes and
;; password-reset notices, nothing else (no HTML, no attachments, no
;; user-authored content: nothing to sanitize into an email).

(require racket/contract net/smtp openssl)

(provide
 (contract-out
  [mail-sender? (-> any/c boolean?)]
  [make-mail-sender
   (->* (string? exact-positive-integer? string? string?)
        (#:hostname string?)
        mail-sender?)]
  [send-code-email
   (->* (mail-sender? string? string? string?)
        (#:send mail-send/c)
        any)]
  [default-send mail-send/c]
  [mail-send/c contract?]))

(struct mail-sender (host port username password hostname))

;; hostname names this server in EHLO (the sending server parameter).
(define (make-mail-sender host port username password
                          #:hostname [hostname "localhost"])
  (mail-sender host port username password hostname))

;; The seam contract: (send host port username password hostname
;; from to subject body).
(define mail-send/c
  (-> string? exact-positive-integer? string? string? string?
      string? string? string? string? any))

;; Default transport: net/smtp over implicit TLS (ssl-connect in
;; secure mode replaces the TCP connect; no STARTTLS round trip).
(define (default-send host port username password hostname
                      from to subject body)
  (define (connect server port-no)
    (ssl-connect server port-no 'secure))
  (parameterize ([smtp-sending-server hostname])
    (smtp-send-message
     host
     from
     (list to)
     (list (format "From: ~a" from)
           (format "To: ~a" to)
           (format "Subject: ~a" subject)
           "MIME-Version: 1.0"
           "Content-Type: text/plain; charset=utf-8"
           "Content-Transfer-Encoding: 8bit")
     (list body)
     #:port-no port
     #:auth-user username
     #:auth-passwd password
     #:tcp-connect connect)))

(define (send-code-email sender to subject body #:send [send default-send])
  (send (mail-sender-host sender)
        (mail-sender-port sender)
        (mail-sender-username sender)
        (mail-sender-password sender)
        (mail-sender-hostname sender)
        (format "signet <~a>" (mail-sender-username sender))
        to subject body))

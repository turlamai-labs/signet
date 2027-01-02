#lang racket/base

;; Outbound mail through the family Resend SMTP relay (implicit TLS
;; on 465). The envelope sender (MAIL FROM) must be a bare address on
;; a verified domain — the SMTP *username* is a relay credential
;; ("resend"), never a valid From. The display name rides only in the
;; From: header. Nothing connects at module load, and tests inject
;; their own transport through the send seam. Messages are plain
;; UTF-8 text with a single subject — verification codes and
;; password-reset notices, nothing else (no HTML, no attachments, no
;; user-authored content: nothing to sanitize into an email).

(require racket/contract racket/string net/smtp openssl)

(provide
 (contract-out
  [mail-sender? (-> any/c boolean?)]
  [make-mail-sender
   (->* (string? exact-positive-integer? string? string?)
        (#:hostname string?
         #:from-address string?
         #:from-name string?)
        mail-sender?)]
  [send-code-email
   (->* (mail-sender? string? string? string?)
        (#:send mail-send/c)
        any)]
  [compose-message-header
   (-> string? string? string? string? string?)]
  [default-send mail-send/c]
  [mail-send/c contract?]))

(struct mail-sender (host port username password hostname
                         from-address from-name))

;; hostname names this server in EHLO (the sending server parameter);
;; from-address is the envelope sender and From: header address;
;; from-name is an optional display name for the header only.
(define (make-mail-sender host port username password
                          #:hostname [hostname "localhost"]
                          #:from-address [from-address username]
                          #:from-name [from-name "signet"])
  (mail-sender host port username password hostname
               from-address from-name))

;; The seam contract: (send host port username password hostname
;; from-address from-display to subject body).
(define mail-send/c
  (-> string? exact-positive-integer? string? string? string?
      string? string? string? string? string? any))

;; "Name <addr>" for the header; the envelope keeps the bare address.
(define (from-header address display)
  (if (string=? display "")
      address
      (format "~a <~a>" display address)))

;; net/smtp's smtp-send-message takes the header as ONE pre-composed
;; string with CRLF line endings (it writes the value raw after DATA);
;; passing a list would go out as the printed list — one mangled line,
;; no parsable headers.
(define (compose-message-header from-address from-display to subject)
  (string-append
   (string-join
    (list (format "From: ~a" (from-header from-address from-display))
          (format "To: ~a" to)
          (format "Subject: ~a" subject)
          "MIME-Version: 1.0"
          "Content-Type: text/plain; charset=utf-8"
          "Content-Transfer-Encoding: 8bit")
    "\r\n")
   "\r\n"))

;; Default transport: net/smtp over implicit TLS (ssl-connect in
;; secure mode replaces the TCP connect; no STARTTLS round trip).
(define (default-send host port username password hostname
                      from-address from-display to subject body)
  (define (connect server port-no)
    (ssl-connect server port-no 'secure))
  (parameterize ([smtp-sending-server hostname])
    (smtp-send-message
     host
     from-address
     (list to)
     (compose-message-header from-address from-display to subject)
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
        (mail-sender-from-address sender)
        (mail-sender-from-name sender)
        to subject body))

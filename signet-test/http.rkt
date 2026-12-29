#lang racket/base

;; Discovery and JWKS responses: the documents oidc-client's
;; discovery parser and JWKS fetcher must accept. The happy-path
;; round trip is: our discovery document feeds parse-provider-
;; metadata; our JWKS bytes feed fetch-jwks through a stubbed getter
;; and then validate an EdDSA token issued from the same keyring.

(require rackunit racket/list racket/string json
         (only-in web-server/http response? response-code response-message)
         (prefix-in h: "../signet/http.rkt")
         (prefix-in t: "../signet/tokens.rkt")
         (prefix-in jose: jose)
         (only-in oidc-client/discovery
                  parse-provider-metadata provider-metadata-jwks-uri)
         (only-in oidc-client/jwks fetch-jwks jwks-select-key)
         (only-in oidc-client/id-token validate-id-token))

(define issuer "https://id.example.com")

;; --- discovery --------------------------------------------------------

(define doc (h:discovery-document issuer))
(check-equal? (hash-ref doc 'issuer) issuer)
(check-equal? (hash-ref doc 'authorization_endpoint)
              (string-append issuer "/authorize"))
(check-equal? (hash-ref doc 'code_challenge_methods_supported) '("S256"))
;; oidc-client's own validator accepts our document.
(check-not-false
 (parse-provider-metadata doc issuer))
(check-equal?
 (provider-metadata-jwks-uri (parse-provider-metadata doc issuer))
 (string-append issuer "/jwks"))

;; --- jwks -------------------------------------------------------------

(define ring
  (t:make-keyring
   (list (t:make-signet-key #:seed
           (jose:base64url-decode
            "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")))))

;; The JWKS document parses as jose JWKs through oidc-client's
;; fetcher over its serialized bytes.
(define jwks-bytes
  (string->bytes/utf-8 (jsexpr->string (h:jwks-document ring))))
(define keys
  (fetch-jwks (string-append issuer "/jwks")
              #:get (lambda (uri)
                      (values 200
                              '("Content-Type: application/json")
                              jwks-bytes))))
(check-equal? (length keys) 1)
(define key (jwks-select-key keys (jose:jwk-kid (first keys))))

;; A token from the same ring validates through the public surface.
(define token
  (t:issue-id-token ring issuer "sub-1" "client-1"
                    #:now 1900000000 #:ttl 300))
(check-not-false
 (validate-id-token token issuer "client-1" key #:now 1900000000))

;; --- error shape ------------------------------------------------------

(check-equal? (response-code (h:oauth-error-response "invalid_grant" "x")) 400)
(define err-body (h:oauth-error-document "invalid_grant" "code expired"))
(check-equal? (hash-ref err-body 'error) "invalid_grant")
(check-equal? (hash-ref err-body 'error_description) "code expired")
(check-not-false (h:oauth-error-response "invalid_grant" "x"))



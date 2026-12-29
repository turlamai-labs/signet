#lang racket/base

;; The OIDC facade's HTTP surface. This module owns request/response
;; shaping only: discovery and JWKS are pure JSON over the keyring;
;; authorize and token delegate to the flow functions and never touch
;; the store or mailer directly. Error responses carry the OAuth 2.0
;; error vocabulary (RFC 6749 section 5.2); HTML is a single minimal
;; login form with no client-side code.

(require racket/contract racket/string json
         web-server/http
         (prefix-in jose: jose)
         (prefix-in tok: "tokens.rkt")
         (prefix-in flow: "flow.rkt"))

(provide
 (contract-out
  [discovery-document (-> string? hash?)]
  [discovery-response (-> string? response?)]
  [jwks-document (-> tok:keyring? hash?)]
  [jwks-response (-> tok:keyring? response?)]
  [json-response (-> hash? response?)]
  [append-query (-> string? (listof (cons/c symbol? string?)) string?)]
  [redirect-response (-> string? response?)]
  [login-form-response
   (->* (string? string?) (#:error (or/c symbol? #f)) response?)]
  [login-form-html
   (->* (string? string?) (#:error (or/c symbol? #f)) string?)]
  [authorize-error-page (-> flow:authorize-failure? response?)]
  [token-success-response
   (-> string? string? exact-positive-integer? string? response?)]
  [token-success-document
   (-> string? string? exact-positive-integer? string? hash?)]
  [userinfo-response (-> hash? response?)]
  [bearer-unauthorized-response (-> string? response?)]
  [oauth-error-document
   (->* (string? string?) (#:description string?) hash?)]
  [oauth-error-response
   (->* (string? string?)
        (#:description string? #:status (or/c 400 401))
        response?)]
  [login-error-text (-> symbol? string?)]))

;; The discovery document (OIDC Discovery 1.0 section 3): every field
;; oidc-client validates plus the endpoints this facade serves.
(define (discovery-document issuer)
  (hasheq
   'issuer issuer
   'authorization_endpoint (string-append issuer "/authorize")
   'token_endpoint (string-append issuer "/token")
   'jwks_uri (string-append issuer "/jwks")
   'userinfo_endpoint (string-append issuer "/userinfo")
   'response_types_supported '("code")
   'subject_types_supported '("public")
   'id_token_signing_alg_values_supported '("EdDSA")
   'scopes_supported '("openid")
   'token_endpoint_auth_methods_supported '("client_secret_basic"
                                            "none")
   'grant_types_supported '("authorization_code")
   'claims_supported '("sub" "iss" "aud" "exp" "iat" "auth_time"
                       "nonce" "azp" "email" "email_verified")
   'code_challenge_methods_supported '("S256")))

(define (json-response document)
  (response/full
   200 #"OK" (current-seconds)
   #"application/json; charset=utf-8"
   '()
   (list (string->bytes/utf-8 (jsexpr->string document)))))

(define (discovery-response issuer)
  (json-response (discovery-document issuer)))

;; The JWKS is the keyring's public export; private members never
;; leave this module.
(define (jwks-document ring)
  (hasheq 'keys
           (for/list ([jwk (in-list (tok:keyring-jwks ring))])
             (hasheq 'kty "OKP"
                     'crv "Ed25519"
                     'x (jose:base64url-encode (jose:jwk-okp-x jwk))
                     'kid (or (jose:jwk-kid jwk) "")
                     'use "sig"))))

(define (jwks-response ring)
  (json-response (jwks-document ring)))

;; RFC 6749 section 5.2 shaped errors, JSON, never HTML.
(define (oauth-error-document error code #:description [description #f])
  (let ([base (hasheq 'error error 'error_description code)])
    (if description
        (hash-set base 'error_uri description)
        base)))

(define (oauth-error-response error code #:description [description #f]
                              #:status [status 400])
  (response/full
   (if (= status 401) 401 400)
   (if (= status 401) #"Unauthorized" #"Bad Request")
   (current-seconds)
   #"application/json; charset=utf-8"
   '()
   (list
    (string->bytes/utf-8
     (jsexpr->string (oauth-error-document error code
                                           #:description description))))))

;; --- flow responses ---------------------------------------------------

;; RFC 3986-safe query append: uri may already carry a query string.
(define (append-query uri params)
  (define encoded
    (string-join
     (for/list ([p (in-list params)])
       (format "~a=~a" (symbol->string (car p)) (uri-encode-part (cdr p))))
     "&"))
  (string-append uri (if (string-contains? uri "?") "&" "?") encoded))

;; Percent-encoding for query values (codes, state, iss are already
;; base64url/word-safe; this is the safety net for arbitrary state).
(define (uri-encode-part s)
  (apply
   string-append
   (for/list ([c (in-string s)])
     (cond
       [(or (char-alphabetic? c) (char-numeric? c)
            (memv c '(#\- #\. #\_ #\~ #\= #\+ #\/ #\:))) (string c)]
       [else
        (apply
         string-append
         (for/list ([x (in-bytes (string->bytes/utf-8 (string c)))])
           (define h (number->string x 16))
           (string-append "%" (if (= 1 (string-length h))
                                  (string-append "0" h) h))))]))))

;; The vocabulary of login-form failures: fixed strings, one per
;; flow symbol, never reflecting user input.
(define (login-error-text reason)
  (case reason
    [(bad-credentials) "邮箱、密码或验证码不正确。"]
    [(throttled) "尝试次数过多，请 15 分钟后再试。"]
    [(no-credentials) "请输入密码，或申请一次性验证码。"]
    [(code-sent) "验证码已发送，请查收邮件。"]
    [else "登录失败，请重试。"]))

;; A single form, no client-side code. The only dynamic values are the
;; action URL (our own issuer-relative path), the signed request token
;; (base64url alphabet plus dots), and a fixed-vocabulary error line;
;; nothing user-typed is echoed back.
(define (login-form-html action-url request #:error [error #f])
  (string-append
   "<!DOCTYPE html>\n"
   "<html lang=\"zh\"><head><meta charset=\"utf-8\">"
   "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
   "<title>signet 登录</title>"
   "<style>body{font-family:system-ui,sans-serif;max-width:22rem;"
   "margin:4rem auto;padding:0 1rem}input{width:100%;margin:.3rem 0;"
   "padding:.6rem;box-sizing:border-box}button{margin:.3rem .3rem .3rem 0;"
   "padding:.6rem 1.2rem}.error{color:#b00020}</style></head><body>"
   "<h1>signet 登录</h1>"
   (if error
       (format "<p class=\"error\" role=\"alert\">~a</p>"
               (login-error-text error))
       "")
   "<form method=\"post\" action=\"" action-url "\">"
   "<input type=\"hidden\" name=\"request\" value=\"" request "\">"
   "<label>邮箱<input type=\"email\" name=\"email\" required "
   "autocomplete=\"username\"></label>"
   "<label>密码<input type=\"password\" name=\"password\" "
   "autocomplete=\"current-password\"></label>"
   "<label>一次性验证码（无密码登录）"
   "<input name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\">"
   "</label>"
   "<button type=\"submit\" name=\"intent\" value=\"login\">登录</button>"
   "<button type=\"submit\" name=\"intent\" value=\"send\">发送验证码</button>"
   "</form></body></html>\n"))

(define (login-form-response action-url request #:error [error #f])
  (response/full
   200 #"OK" (current-seconds)
   #"text/html; charset=utf-8"
   '()
   (list (string->bytes/utf-8
          (login-form-html action-url request #:error error)))))

;; RFC 6749 section 4.1.2.1: an invalid client/redirect renders an
;; error page; a validated redirect carries the error back instead.
(define (authorize-error-page failure)
  (response/full
   400 #"Bad Request" (current-seconds)
   #"text/html; charset=utf-8"
   '()
   (list
    (string->bytes/utf-8
     (string-append
      "<!DOCTYPE html>\n<html lang=\"zh\"><head><meta charset=\"utf-8\">"
      "<title>signet 授权失败</title></head><body>"
      "<h1>授权请求无效</h1>"
      "<p>" (flow:authorize-failure-error failure) ": "
      (flow:authorize-failure-description failure) "</p>"
      "</body></html>\n")))))

(define (redirect-response uri)
  (response/full
   302 #"Found" (current-seconds)
   #"text/html; charset=utf-8"
   (list (make-header #"Location" (string->bytes/utf-8 uri)))
   '()))

;; OIDC Core section 3.1.3.3: the token response carries the ID token
;; alongside the OAuth 2.0 fields.
(define (token-success-document access-token token-type expires-in id-token)
  (hasheq 'access_token access-token
          'token_type token-type
          'expires_in expires-in
          'id_token id-token
          'scope "openid"))

(define (token-success-response access-token token-type expires-in id-token)
  (json-response
   (token-success-document access-token token-type expires-in id-token)))

(define (userinfo-response claims)
  (json-response claims))

;; RFC 6750 section 3: 401 with WWW-Authenticate on a bad bearer.
(define (bearer-unauthorized-response description)
  (response/full
   401 #"Unauthorized" (current-seconds)
   #"application/json; charset=utf-8"
   (list (make-header #"WWW-Authenticate"
                      (string->bytes/utf-8
                       (string-append "Bearer error=\"invalid_token\", "
                                      "error_description=\"" description "\""))))
   (list #"{}")))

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
  [authorize-error-page (-> string? string? response?)]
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
    [(send-failed) "验证码发送失败，请稍后重试。"]
    [else "登录失败，请重试。"]))

;; Shared page shell: tokens only, both color schemes, no client-side
;; code. Reused by the login form and the authorize error page.
(define page-css
  (string-append
   ":root{color-scheme:light dark}"
   "*{box-sizing:border-box;margin:0}"
   "body{font-family:system-ui,-apple-system,'PingFang SC',"
   "'Microsoft YaHei',sans-serif;line-height:1.6;"
   "background:#f5f6f8;color:#1f2328;"
   "min-height:100vh;display:flex;align-items:center;"
   "justify-content:center;padding:24px}"
   "@media(prefers-color-scheme:dark){body{background:#15171c;"
   "color:#e6e8eb}}"
   ".card{width:100%;max-width:380px;background:#fff;border-radius:16px;"
   "padding:36px 32px;box-shadow:0 1px 2px rgba(0,0,0,.04),"
   "0 12px 32px rgba(0,0,0,.08)}"
   "@media(prefers-color-scheme:dark){.card{background:#1e2128;"
   "box-shadow:0 1px 2px rgba(0,0,0,.3),0 12px 32px rgba(0,0,0,.4)}}"
   "h1{font-size:20px;font-weight:600;letter-spacing:.2px}"
   ".sub{margin-top:6px;font-size:14px;color:#6b7280}"
   "@media(prefers-color-scheme:dark){.sub{color:#9aa1ab}}"
   "form{margin-top:28px}"
   "label{display:block;font-size:13px;color:#57606a;margin-top:18px}"
   "@media(prefers-color-scheme:dark){label{color:#9aa1ab}}"
   "input{width:100%;font:inherit;font-size:16px;color:inherit;"
   "margin-top:6px;padding:11px 14px;border:1px solid #d0d7de;"
   "border-radius:8px;background:transparent;"
   "transition:border-color .15s,box-shadow .15s}"
   "input:focus{outline:none;border-color:#2f6fed;"
   "box-shadow:0 0 0 3px rgba(47,111,237,.18)}"
   "@media(prefers-color-scheme:dark){input{border-color:#3a4150}}"
   ".hint{font-size:12px;color:#8b929c;margin-top:4px}"
   ".notice{margin-top:22px;padding:10px 14px;border-radius:8px;"
   "font-size:14px}"
   ".error{background:rgba(220,38,38,.08);color:#c2372f}"
   ".ok{background:rgba(22,138,24,.08);color:#217a26}"
   "@media(prefers-color-scheme:dark){.error{background:"
   "rgba(248,113,113,.12);color:#f87171}.ok{background:"
   "rgba(74,222,128,.1);color:#4ade80}}"
   "button{width:100%;font:inherit;font-size:15px;font-weight:500;"
   "margin-top:14px;padding:11px 0;border-radius:8px;cursor:pointer;"
   "transition:background .15s,border-color .15s}"
   ".primary{background:#2f6fed;border:1px solid #2f6fed;color:#fff}"
   ".primary:hover{background:#2860d4}"
   ".secondary{background:transparent;border:1px solid #d0d7de;"
   "color:#374151}"
   ".secondary:hover{border-color:#9aa1ab}"
   "@media(prefers-color-scheme:dark){.secondary{border-color:#3a4150;"
   "color:#c9d1d9}}"))

;; A single form, no client-side code. The only dynamic values are the
;; action URL (our own issuer-relative path), the signed request token
;; (base64url alphabet plus dots), and a fixed-vocabulary notice line;
;; nothing user-typed is echoed back.
(define (login-form-html action-url request #:error [error #f])
  (string-append
   "<!DOCTYPE html>\n"
   "<html lang=\"zh\"><head><meta charset=\"utf-8\">"
   "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
   "<title>账号登录</title>"
   "<style>" page-css "</style></head><body>"
   "<main class=\"card\">"
   "<h1>账号登录</h1>"
   "<p class=\"sub\">使用您的邮箱登录</p>"
   (if error
       (format "<p class=\"notice ~a\" role=\"alert\">~a</p>"
               (if (eq? error 'code-sent) "ok" "error")
               (login-error-text error))
       "")
   "<form method=\"post\" action=\"" action-url "\">"
   "<input type=\"hidden\" name=\"request\" value=\"" request "\">"
   "<label>邮箱<input type=\"email\" name=\"email\" required "
   "autocomplete=\"username\"></label>"
   "<label>密码<input type=\"password\" name=\"password\" "
   "autocomplete=\"current-password\"></label>"
   "<label>一次性验证码"
   "<input name=\"code\" inputmode=\"numeric\" "
   "autocomplete=\"one-time-code\">"
   "<span class=\"hint\">无密码登录：先点下方「发送验证码」</span></label>"
   "<button type=\"submit\" name=\"intent\" value=\"login\" "
   "class=\"primary\">登录</button>"
   "<button type=\"submit\" name=\"intent\" value=\"send\" "
   "class=\"secondary\">发送验证码</button>"
   "</form></main></body></html>\n"))

(define (login-form-response action-url request #:error [error #f])
  (response/full
   200 #"OK" (current-seconds)
   #"text/html; charset=utf-8"
   '()
   (list (string->bytes/utf-8
          (login-form-html action-url request #:error error)))))

;; RFC 6749 section 4.1.2.1: an invalid client/redirect renders an
;; error page; a validated redirect carries the error back instead.
(define (authorize-error-page error description)
  (response/full
   400 #"Bad Request" (current-seconds)
   #"text/html; charset=utf-8"
   '()
   (list
    (string->bytes/utf-8
     (string-append
      "<!DOCTYPE html>\n<html lang=\"zh\"><head><meta charset=\"utf-8\">"
      "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
      "<title>授权失败</title>"
      "<style>" page-css "</style></head><body>"
      "<main class=\"card\">"
      "<h1>授权请求无效</h1>"
      "<p class=\"sub\">请从应用重新发起登录。</p>"
      "<p class=\"notice error\" role=\"alert\">" error ": " description "</p>"
      "</main></body></html>\n")))))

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

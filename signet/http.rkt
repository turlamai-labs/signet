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
   (->* (string? string? exact-positive-integer? (or/c string? #f))
        (#:scope string? #:refresh-token (or/c string? #f)) response?)]
  [token-success-document
   (->* (string? string? exact-positive-integer? (or/c string? #f))
        (#:scope string? #:refresh-token (or/c string? #f)) hash?)]
  [userinfo-response (-> hash? response?)]
  [introspection-response (-> hash? response?)]
  [revocation-response (-> response?)]
  [bearer-unauthorized-response (-> string? response?)]
  [oauth-error-document
   (->* (string? string?) (#:description string?) hash?)]
  [oauth-error-response
   (->* (string? string?)
        (#:description string? #:status (or/c 400 401))
        response?)]
  [login-error-text (-> symbol? string?)]
  [html-escape (-> any/c string?)]
  [page-html (-> string? string? string?)]
  [html-response (->* (string?) (#:status exact-nonnegative-integer?)
                      response?)]
  [utc-stamp (-> exact-nonnegative-integer? string?)]
  [reset-page-response (->* () (#:notice (or/c symbol? #f)) response?)]
  [signup-page-response
   (->* () (#:notice (or/c symbol? #f) #:email string?) response?)]
  [signup-done-response (-> string? response?)]
  [signed-out-response (->* () (#:client (or/c string? #f)) response?)]
  [account-link-form-response (->* () (#:notice (or/c symbol? #f)) response?)]
  [account-page-response
   (->* (string? list? string?) (#:notice (or/c symbol? #f)) response?)]
  [admin-login-response (->* () (#:notice (or/c symbol? #f)) response?)]
  [admin-page-response
   (->* (string? list? list? list? string?) (#:notice (or/c symbol? #f))
        response?)]
  [admin-client-secret-response (-> string? string? response?)]
  [device-code-page-response
   (->* () (#:error (or/c symbol? #f) #:user-code string?) response?)]
  [device-approve-page-response
   (->* (string? string? string?) (#:error (or/c symbol? #f)) response?)]
  [device-result-response (-> boolean? response?)]
  [device-authorization-response (-> hash? response?)]))

(define (account-link-form-response #:notice [notice #f])
  (html-response (account-link-form-html #:notice notice)))

(define (account-page-response email events token #:notice [notice #f])
  (html-response (account-page-html email events token #:notice notice)))

(define (admin-page-response admin-email accounts clients audits csrf
                             #:notice [notice #f])
  (html-response (admin-page-html admin-email accounts clients audits csrf
                                  #:notice notice)))

;; The discovery document (OIDC Discovery 1.0 section 3): every field
;; oidc-client validates plus the endpoints this facade serves.
(define (discovery-document issuer)
  (hasheq
   'issuer issuer
   'authorization_endpoint (string-append issuer "/authorize")
   'token_endpoint (string-append issuer "/token")
   'jwks_uri (string-append issuer "/jwks")
   'userinfo_endpoint (string-append issuer "/userinfo")
   'end_session_endpoint (string-append issuer "/logout")
   'introspection_endpoint (string-append issuer "/introspect")
   'revocation_endpoint (string-append issuer "/revoke")
   ;; RFC 8628 section 3.1: the device starts here and a person approves on
   ;; the human-facing page named by verification_uri.
   'device_authorization_endpoint (string-append issuer "/device_authorization")
   'response_types_supported '("code")
   'subject_types_supported '("public")
   'id_token_signing_alg_values_supported '("EdDSA")
   'scopes_supported '("openid" "email" "offline_access")
   'token_endpoint_auth_methods_supported '("client_secret_basic"
                                            "none")
   'introspection_endpoint_auth_methods_supported '("client_secret_basic")
   'revocation_endpoint_auth_methods_supported '("client_secret_basic")
   'grant_types_supported '("authorization_code" "refresh_token"
                            "client_credentials"
                            "urn:ietf:params:oauth:grant-type:device_code")
   'claims_supported '("sub" "iss" "aud" "exp" "iat" "auth_time"
                       "nonce" "azp" "email" "email_verified")
   'code_challenge_methods_supported '("S256")))

(define (json-response document)
  (response/full
   200 #"OK" (current-seconds)
   #"application/json; charset=utf-8"
   '()
   (list (string->bytes/utf-8 (jsexpr->string document)))))

;; RFC 6749 section 5.1 and RFC 7662 section 2.2: responses that carry
;; credentials must never be cached by a proxy or a browser.
(define (no-store-headers)
  (list (make-header #"Cache-Control" #"no-store")
        (make-header #"Pragma" #"no-cache")))

(define (credential-response document)
  (response/full
   200 #"OK" (current-seconds)
   #"application/json; charset=utf-8"
   (no-store-headers)
   (list (string->bytes/utf-8 (jsexpr->string document)))))

(define (introspection-response document)
  (credential-response document))

;; RFC 7009 section 2.2: an empty JSON object, always 200, never cached.
(define (revocation-response)
  (credential-response (hasheq)))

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
   "color:#c9d1d9}}"
   ;; Wider shell for the tables (account page and admin console).
   ".card.wide{max-width:860px}"
   "h2{font-size:15px;font-weight:600;margin-top:28px}"
   "table{width:100%;border-collapse:collapse;font-size:14px;margin-top:10px}"
   "th{text-align:left;font-weight:600;font-size:13px;color:#57606a;"
   "padding:8px 6px;border-bottom:1px solid #e5e8eb}"
   "td{padding:9px 6px;border-bottom:1px solid #f0f2f4;vertical-align:middle}"
   "@media(prefers-color-scheme:dark){th{color:#9aa1ab;border-color:#2f3542}"
   "td{border-color:#262b35}}"
   ".mini{width:auto;margin:0;padding:5px 11px;font-size:13px;"
   "border-radius:6px}"
   ".danger{background:rgba(220,38,38,.06);border:1px solid "
   "rgba(220,38,38,.3);color:#c2372f}"
   ".danger:hover{background:rgba(220,38,38,.12)}"
   "@media(prefers-color-scheme:dark){.danger{color:#f87171;"
   "border-color:rgba(248,113,113,.4)}}"
   ".pill{display:inline-block;font-size:12px;line-height:18px;"
   "padding:0 8px;border-radius:999px;background:rgba(47,111,237,.1);"
   "color:#2f6fed}"
   ".tools{display:flex;gap:6px;flex-wrap:wrap}"
   ".muted{color:#8b929c}"))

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
   "</form>"
   "<p class=\"hint\">第一次使用？<a href=\"/signup\">创建账号</a>"
   "　忘记密码？<a href=\"/reset\">重置密码</a></p>"
   "</main></body></html>\n"))

(define (login-form-response action-url request #:error [error #f])
  (response/full
   200 #"OK" (current-seconds)
   #"text/html; charset=utf-8"
   '()
   (list (string->bytes/utf-8
          (login-form-html action-url request #:error error)))))

;; --- device authorization pages (RFC 8628 section 3.3) ----------------

;; The person-facing half of a device grant. Nothing here echoes what was
;; typed back into the page: a wrong code is a fixed line, and the code
;; that reaches the form is the one the server read back out of the store.
(define (device-code-page-html #:error [error #f] #:user-code [user-code ""])
  (string-append
   "<!DOCTYPE html>\n"
   "<html lang=\"zh\"><head><meta charset=\"utf-8\">"
   "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
   "<title>设备登录</title>"
   "<style>" page-css "</style></head><body>"
   "<main class=\"card\">"
   "<h1>设备登录</h1>"
   "<p class=\"sub\">在这台设备上输入屏幕上显示的代码</p>"
   (device-notice-html error)
   "<form method=\"post\" action=\"/device\">"
   "<label>设备代码<input name=\"user_code\" required "
   "autocomplete=\"off\" autocapitalize=\"characters\" "
   "value=\"" (html-escape user-code) "\"></label>"
   "<button type=\"submit\" name=\"intent\" value=\"check\" "
   "class=\"primary\">继续</button>"
   "</form>"
   "<p class=\"hint\">代码显示的几分钟内有效；批准后设备就能拿到它自己的登录状态。</p>"
   "</main></body></html>\n"))

(define (device-notice-html error)
  (cond
    [(not error) ""]
    [(eq? error 'unknown-code)
     "<p class=\"notice error\" role=\"alert\">代码无效或已过期，请在设备上重新发起。</p>"]
    [(eq? error 'expired)
     "<p class=\"notice error\" role=\"alert\">代码已过期，请在设备上重新发起。</p>"]
    [(eq? error 'closed)
     "<p class=\"notice error\" role=\"alert\">这个代码已经处理过了，请在设备上重新发起。</p>"]
    [(eq? error 'bad-credentials)
     "<p class=\"notice error\" role=\"alert\">邮箱、密码或验证码不正确。</p>"]
    [(eq? error 'throttled)
     "<p class=\"notice error\" role=\"alert\">尝试次数过多，请稍后再试。</p>"]
    [(eq? error 'no-credentials)
     "<p class=\"notice error\" role=\"alert\">请填写密码或邮箱验证码。</p>"]
    [(eq? error 'code-sent)
     "<p class=\"notice ok\" role=\"status\">验证码已发送，请查收邮件。</p>"]
    [else "<p class=\"notice error\" role=\"alert\">操作失败，请重试。</p>"]))

;; Approval is a login plus a yes: the same credential fields the authorize
;; form uses, with the device code carried in a hidden field instead of a
;; signed request (the code is already a server-side row, so there is
;; nothing to sign).
(define (device-approve-page-html user-code client-id scope
                                  #:error [error #f])
  (string-append
   "<!DOCTYPE html>\n"
   "<html lang=\"zh\"><head><meta charset=\"utf-8\">"
   "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
   "<title>批准设备登录</title>"
   "<style>" page-css "</style></head><body>"
   "<main class=\"card\">"
   "<h1>批准这台设备</h1>"
   "<p class=\"sub\">" (html-escape client-id) " 想让这台设备以您的账号登录</p>"
   "<p class=\"hint\">将获得的权限：" (html-escape scope) "</p>"
   (device-notice-html error)
   "<form method=\"post\" action=\"/device\">"
   "<input type=\"hidden\" name=\"user_code\" value=\"" (html-escape user-code) "\">"
   "<label>邮箱<input type=\"email\" name=\"email\" required "
   "autocomplete=\"username\"></label>"
   "<label>密码<input type=\"password\" name=\"password\" "
   "autocomplete=\"current-password\"></label>"
   "<label>一次性验证码<input name=\"code\" inputmode=\"numeric\" "
   "autocomplete=\"one-time-code\">"
   "<span class=\"hint\">无密码登录：先点下方「发送验证码」</span></label>"
   "<button type=\"submit\" name=\"intent\" value=\"approve\" "
   "class=\"primary\">批准登录</button>"
   "<button type=\"submit\" name=\"intent\" value=\"deny\" "
   "class=\"danger\">拒绝</button>"
   "<button type=\"submit\" name=\"intent\" value=\"send\" "
   "class=\"secondary\">发送验证码</button>"
   "</form>"
   "</main></body></html>\n"))

;; The device screen never shows who approved: the code is the only thing
;; tying the two surfaces together, and naming the account would let
;; anyone holding a code learn an address.
(define (device-result-page-html approved?)
  (page-html
   (if approved? "已批准" "已拒绝")
   (string-append
    "<main class=\"card\">"
    "<h1>" (if approved? "已批准这台设备" "已拒绝这台设备") "</h1>"
    "<p class=\"sub\">"
    (if approved? "可以回到设备上，它会自动完成登录。" "设备不会拿到任何令牌。")
    "</p>"
    "</main>")))

(define (device-code-page-response #:error [error #f] #:user-code [user-code ""])
  (html-response (device-code-page-html #:error error #:user-code user-code)))

(define (device-approve-page-response user-code client-id scope
                                      #:error [error #f])
  (html-response (device-approve-page-html user-code client-id scope
                                           #:error error)))

(define (device-result-response approved?)
  (html-response (device-result-page-html approved?)))

(define (device-authorization-response document)
  (credential-response document))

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
;; alongside the OAuth 2.0 fields. A refresh response has no ID token, and
;; `scope` echoes what was actually granted rather than what was asked for.
(define (token-success-document access-token token-type expires-in id-token
                                 #:scope [scope "openid"]
                                 #:refresh-token [refresh-token #f])
  (define base
    (hasheq 'access_token access-token
            'token_type token-type
            'expires_in expires-in
            'scope scope))
  (cond
    [refresh-token (hash-set (if id-token (hash-set base 'id_token id-token) base)
                             'refresh_token refresh-token)]
    [id-token (hash-set base 'id_token id-token)]
    [else base]))

(define (token-success-response access-token token-type expires-in id-token
                                #:scope [scope "openid"]
                                #:refresh-token [refresh-token #f])
  (credential-response
   (token-success-document access-token token-type expires-in id-token
                           #:scope scope #:refresh-token refresh-token)))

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

;; --- self-service and admin pages -------------------------------------

;; Everything on these pages that came from a database row passes through
;; here: addresses and user agents are attacker-controlled strings in the
;; general case, and a device label is exactly the kind of thing a hostile
;; client would love to make a browser run.
(define (html-escape s)
  (apply string-append
         (for/list ([c (in-string (format "~a" (or s "")))])
           (case c
             [(#\<) "&lt;"]
             [(#\>) "&gt;"]
             [(#\&) "&amp;"]
             [(#\") "&quot;"]
             [(#\') "&#39;"]
             [else (string c)]))))

(define (two-digit n) (if (< n 10) (string-append "0" (number->string n))
                          (number->string n)))

(define (utc-stamp seconds)
  (define d (seconds->date seconds #f))
  (string-append (number->string (date-year d)) "-"
                 (two-digit (date-month d)) "-"
                 (two-digit (date-day d)) " "
                 (two-digit (date-hour d)) ":"
                 (two-digit (date-minute d)) " UTC"))

(define (page-html title body)
  (string-append
   "<!DOCTYPE html>\n<html lang=\"zh\"><head><meta charset=\"utf-8\">"
   "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
   "<title>" title "</title><style>" page-css "</style></head><body>"
   body "</body></html>\n"))

(define (html-response content #:status [status 200])
  (response/full status #"OK" (current-seconds)
                 #"text/html; charset=utf-8" '()
                 (list (string->bytes/utf-8 content))))

(define (notice-html notice)
  (cond
    [(not notice) ""]
    [(eq? notice 'ok)
     "<p class=\"notice ok\" role=\"status\">链接已发送，请查收邮件。</p>"]
    [(eq? notice 'sent)
     "<p class=\"notice ok\" role=\"status\">验证码已发送，请查收邮件。</p>"]
    [(eq? notice 'reset-ok)
     "<p class=\"notice ok\" role=\"status\">密码已更新，所有设备已退出登录。请回应用重新登录。</p>"]
    [(eq? notice 'revoked)
     "<p class=\"notice ok\" role=\"status\">已让所有设备退出登录。</p>"]
    [(eq? notice 'bad-code)
     "<p class=\"notice error\" role=\"alert\">验证码不正确或已过期，请重新获取。</p>"]
    [(eq? notice 'weak-password)
     "<p class=\"notice error\" role=\"alert\">密码太短：至少 10 个字符。</p>"]
    [(eq? notice 'link-bad)
     "<p class=\"notice error\" role=\"alert\">链接无效或已过期，请重新申请。</p>"]
    [(eq? notice 'admin-bad)
     "<p class=\"notice error\" role=\"alert\">邮箱、密码或验证码不正确，或该账号不是管理员。</p>"]
    [(eq? notice 'csrf)
     "<p class=\"notice error\" role=\"alert\">表单已过期，请重新登录后再操作。</p>"]
    [(eq? notice 'self)
     "<p class=\"notice error\" role=\"alert\">不能对自己执行禁用或删除。</p>"]
    [(eq? notice 'confirm)
     "<p class=\"notice error\" role=\"alert\">删除需要二次确认。</p>"]
    [(eq? notice 'not-found)
     "<p class=\"notice error\" role=\"alert\">找不到该账号。</p>"]
    [(eq? notice 'disabled)
     "<p class=\"notice ok\" role=\"status\">已禁用该账号。</p>"]
    [(eq? notice 'enabled)
     "<p class=\"notice ok\" role=\"status\">已启用该账号。</p>"]
    [(eq? notice 'deleted)
     "<p class=\"notice ok\" role=\"status\">已删除该账号及其令牌。</p>"]
    [(eq? notice 'exists)
     "<p class=\"notice error\" role=\"alert\">该邮箱已经注册过了，请直接登录；忘记密码可在登录页重置。</p>"]
    [(eq? notice 'register-ok)
     "<p class=\"notice ok\" role=\"status\">账号已创建。</p>"]
    [(eq? notice 'client-added)
     "<p class=\"notice ok\" role=\"status\">客户端已新增。</p>"]
    [(eq? notice 'client-rotated)
     "<p class=\"notice ok\" role=\"status\">密钥已轮换，旧密钥立即失效。</p>"]
    [(eq? notice 'client-deleted)
     "<p class=\"notice ok\" role=\"status\">客户端已删除，其授权码与令牌已一并清理。</p>"]
    [(eq? notice 'client-exists)
     "<p class=\"notice error\" role=\"alert\">该 client_id 已存在，请换一个或轮换它的密钥。</p>"]
    [(eq? notice 'client-missing)
     "<p class=\"notice error\" role=\"alert\">找不到该客户端。</p>"]
    [(eq? notice 'client-bad)
     "<p class=\"notice error\" role=\"alert\">客户端表单不完整或 scope 为空。</p>"]
    [else "<p class=\"notice error\" role=\"alert\">操作失败，请重试。</p>"]))

;; --- password reset ---------------------------------------------------

(define (reset-page-html #:notice [notice #f])
  (page-html
   "重置密码"
   (string-append
    "<main class=\"card\">"
    "<h1>重置密码</h1>"
    "<p class=\"sub\">先用邮箱接收验证码，再设置新密码。</p>"
    (notice-html notice)
    "<form method=\"post\" action=\"/reset\">"
    "<label>邮箱<input type=\"email\" name=\"email\" required "
    "autocomplete=\"username\"></label>"
    "<label>验证码<input name=\"code\" inputmode=\"numeric\" "
    "autocomplete=\"one-time-code\">"
    "<span class=\"hint\">先点下方「发送验证码」</span></label>"
    "<label>新密码<input type=\"password\" name=\"password\" "
    "autocomplete=\"new-password\" minlength=\"10\">"
    "<span class=\"hint\">至少 10 个字符；建议用一句只有您记得的话</span></label>"
    "<button type=\"submit\" name=\"intent\" value=\"reset\" class=\"primary\">"
    "设置新密码</button>"
    "<button type=\"submit\" name=\"intent\" value=\"send\" class=\"secondary\">"
    "发送验证码</button>"
    "</form></main>")))

(define (reset-page-response #:notice [notice #f])
  (html-response (reset-page-html #:notice notice)))

;; --- registration (self-service) --------------------------------------

;; Same two-step shape as the reset page — the mailbox proves the address,
;; the code carries the proof — so the form stays a single screen.
(define (signup-page-html #:notice [notice #f] #:email [email ""])
  (page-html
   "创建账号"
   (string-append
    "<main class=\"card\">"
    "<h1>创建账号</h1>"
    "<p class=\"sub\">用邮箱接收验证码，再设置密码。"
    "已有账号？<a href=\"/authorize\">去登录</a></p>"
    (notice-html notice)
    "<form method=\"post\" action=\"/signup\">"
    "<label>邮箱<input type=\"email\" name=\"email\" required "
    "autocomplete=\"username\" value=\"" (html-escape email) "\"></label>"
    "<label>验证码<input name=\"code\" inputmode=\"numeric\" "
    "autocomplete=\"one-time-code\">"
    "<span class=\"hint\">先点下方「发送验证码」</span></label>"
    "<label>密码<input type=\"password\" name=\"password\" "
    "autocomplete=\"new-password\" minlength=\"10\">"
    "<span class=\"hint\">至少 10 个字符</span></label>"
    "<button type=\"submit\" name=\"intent\" value=\"signup\" class=\"primary\">"
    "创建账号</button>"
    "<button type=\"submit\" name=\"intent\" value=\"send\" class=\"secondary\">"
    "发送验证码</button>"
    "</form></main>")))

(define (signup-page-response #:notice [notice #f] #:email [email ""])
  (html-response (signup-page-html #:notice notice #:email email)))

(define (signup-done-response email)
  (html-response
   (page-html
    "账号已创建"
    (string-append
     "<main class=\"card\">"
     "<h1>账号已创建</h1>"
     "<p class=\"sub\">" (html-escape email)
     " 现在可以回到应用继续登录。</p>"
     "<p class=\"hint\">已有会话的应用无需操作，直接重新发起登录即可。</p>"
     "</main>"))))

;; RP-initiated logout with no post_logout_redirect_uri: there is nowhere
;; to send the browser, so it lands here.
(define (signed-out-response #:client [client #f])
  (html-response
   (page-html
    "已退出登录"
    (string-append
     "<main class=\"card\">"
     "<h1>已退出登录</h1>"
     "<p class=\"sub\">"
     (if client
         (string-append "已按 " (html-escape client) " 的要求退出登录。")
         "已退出登录。")
     "再访问应用时会重新要求登录。</p>"
     "</main>"))))

;; --- account page (mailed link) ---------------------------------------

(define (account-link-form-html #:notice [notice #f])
  (page-html
   "账户设备"
   (string-append
    "<main class=\"card\">"
    "<h1>查看登录设备</h1>"
    "<p class=\"sub\">向您的邮箱发送一个 15 分钟有效的链接。</p>"
    (notice-html notice)
    "<form method=\"post\" action=\"/account\">"
    "<label>邮箱<input type=\"email\" name=\"email\" required "
    "autocomplete=\"username\"></label>"
    "<button type=\"submit\" name=\"intent\" value=\"send\" class=\"primary\">"
    "发送链接</button>"
    "</form>"
    "<p class=\"hint\">忘记密码？<a href=\"/reset\">重置密码</a></p>"
    "</main>")))

(define (account-page-html email events token #:notice [notice #f])
  (define rows
    (if (null? events)
        "<tr><td colspan=\"3\" class=\"muted\">暂无登录记录。</td></tr>"
        (apply
         string-append
         (for/list ([e (in-list events)])
           (format "<tr><td>~a</td><td>~a</td><td class=\"muted\">~a</td></tr>"
                   (utc-stamp (hash-ref e 'at))
                   (html-escape (hash-ref e 'device))
                   (html-escape (or (hash-ref e 'client #f) "—")))))))
  (page-html
   "账户设备"
   (string-append
    "<main class=\"card wide\">"
    "<h1>账户</h1>"
    "<p class=\"sub\">" (html-escape email) "</p>"
    (notice-html notice)
    "<h2>最近登录</h2>"
    "<table><thead><tr><th>时间</th><th>设备</th><th>应用</th></tr></thead>"
    "<tbody>" rows "</tbody></table>"
    "<form method=\"post\" action=\"/account\">"
    "<input type=\"hidden\" name=\"t\" value=\"" (html-escape token) "\">"
    "<button type=\"submit\" name=\"action\" value=\"revoke-all\" "
    "class=\"danger\">所有设备退出登录</button>"
    "</form>"
    "<p class=\"hint\">修改密码请使用 <a href=\"/reset\">重置密码</a>；"
    "此链接 15 分钟后失效。</p>"
    "</main>")))

;; --- admin console ----------------------------------------------------

(define (admin-login-html #:notice [notice #f])
  (page-html
   "管理后台"
   (string-append
    "<main class=\"card\">"
    "<h1>管理后台</h1>"
    "<p class=\"sub\">需要密码与邮箱验证码两项。</p>"
    (notice-html notice)
    "<form method=\"post\" action=\"/admin/login\">"
    "<label>邮箱<input type=\"email\" name=\"email\" required "
    "autocomplete=\"username\"></label>"
    "<label>密码<input type=\"password\" name=\"password\" "
    "autocomplete=\"current-password\"></label>"
    "<label>验证码<input name=\"code\" inputmode=\"numeric\" "
    "autocomplete=\"one-time-code\">"
    "<span class=\"hint\">在登录页申请「发送验证码」即可收到</span></label>"
    "<button type=\"submit\" class=\"primary\">登录</button>"
    "</form></main>")))

(define (admin-login-response #:notice [notice #f])
  (html-response (admin-login-html #:notice notice)))

(define (yes-no b) (if b "是" "否"))

(define (admin-account-row a csrf)
  (define email (hash-ref a 'email))
  (string-append
   "<tr><td>" (html-escape email) "</td>"
   "<td>" (yes-no (hash-ref a 'verified?)) "</td>"
   "<td>" (yes-no (hash-ref a 'disabled?)) "</td>"
   "<td>" (yes-no (hash-ref a 'admin?)) "</td>"
   "<td><div class=\"tools\">"
   (if (hash-ref a 'disabled?)
       (format "<form method=\"post\" action=\"/admin/action\"><input type=\"hidden\" name=\"csrf\" value=\"~a\"><input type=\"hidden\" name=\"email\" value=\"~a\"><button class=\"mini secondary\" name=\"action\" value=\"enable\">启用</button></form>"
               csrf (html-escape email))
       (format "<form method=\"post\" action=\"/admin/action\"><input type=\"hidden\" name=\"csrf\" value=\"~a\"><input type=\"hidden\" name=\"email\" value=\"~a\"><button class=\"mini secondary\" name=\"action\" value=\"disable\">禁用</button></form>"
               csrf (html-escape email)))
   (format "<form method=\"post\" action=\"/admin/action\"><input type=\"hidden\" name=\"csrf\" value=\"~a\"><input type=\"hidden\" name=\"email\" value=\"~a\"><input type=\"hidden\" name=\"confirm\" value=\"delete\"><button class=\"mini danger\" name=\"action\" value=\"delete\">删除</button></form>"
           csrf (html-escape email))
   "</div></td></tr>"))

(define (admin-client-row c csrf)
  (define id (hash-ref c 'client-id))
  (format (string-append
           "<tr><td>~a</td><td>~a</td><td>~a</td><td>~a</td><td>"
           "<form method=\"post\" action=\"/admin/action\" class=\"inline\">"
           "<input type=\"hidden\" name=\"csrf\" value=\"~a\">"
           "<input type=\"hidden\" name=\"action\" value=\"client-rotate\">"
           "<input type=\"hidden\" name=\"client_id\" value=\"~a\">"
           "<button type=\"submit\">轮换密钥</button></form>"
           "<form method=\"post\" action=\"/admin/action\" class=\"inline\">"
           "<input type=\"hidden\" name=\"csrf\" value=\"~a\">"
           "<input type=\"hidden\" name=\"action\" value=\"client-delete\">"
           "<input type=\"hidden\" name=\"client_id\" value=\"~a\">"
           "<input type=\"hidden\" name=\"confirm\" value=\"delete\">"
           "<button type=\"submit\" class=\"danger\">删除</button></form>"
           "</td></tr>")
          (html-escape id)
          (html-escape (hash-ref c 'scope))
          (html-escape (hash-ref c 'redirect-uris))
          (yes-no (hash-ref c 'secret?))
          csrf (html-escape id) csrf (html-escape id)))

(define (admin-client-add-form csrf)
  (string-append
   "<form method=\"post\" action=\"/admin/action\" class=\"stack\">"
   "<input type=\"hidden\" name=\"csrf\" value=\"" (html-escape csrf) "\">"
   "<input type=\"hidden\" name=\"action\" value=\"client-add\">"
   "<label>client_id<input name=\"client_id\" required "
   "placeholder=\"publy\"></label>"
   "<label>允许的 scope<input name=\"scope\" value=\"openid\">"
   "<span class=\"hint\">空格分隔；机器调用者只能在此基础上申请</span></label>"
   "<label>redirect_uri<input name=\"redirect_uris\" "
   "placeholder=\"https://app.example.com/cb\">"
   "<span class=\"hint\">空格分隔；纯机器调用可留空</span></label>"
   "<label>密钥<select name=\"secret_mode\">"
   "<option value=\"generate\">生成密钥（confidential）</option>"
   "<option value=\"public\">无密钥（public，仅授权码 + PKCE）</option>"
   "</select></label>"
   "<button type=\"submit\" class=\"primary\">新增客户端</button>"
   "</form>"))

;; Shown exactly once, right after generation: the hash is what rests in
;; the store, so there is no page that could show it again.
(define (admin-client-secret-html client-id secret)
  (page-html
   "客户端密钥"
   (string-append
    "<main class=\"card wide\">"
    "<h1>客户端密钥</h1>"
    "<p class=\"notice ok\" role=\"status\">密钥只显示这一次，离开本页后无法再查看；"
    "丢了就轮换，不要留下来源不明的副本。</p>"
    "<p class=\"hint\">client_id</p>"
    "<p class=\"code\">" (html-escape client-id) "</p>"
    "<p class=\"hint\">client_secret</p>"
    "<p class=\"code\">" (html-escape secret) "</p>"
    "<p><a href=\"/admin\">返回管理后台</a></p>"
    "</main>")))

(define (admin-client-secret-response client-id secret)
  (html-response (admin-client-secret-html client-id secret)))

(define (admin-page-html admin-email accounts clients audits csrf
                         #:notice [notice #f])
  (define account-rows
    (if (null? accounts) "<tr><td colspan=\"5\" class=\"muted\">暂无账号。</td></tr>"
        (apply string-append
               (for/list ([a (in-list accounts)]) (admin-account-row a csrf)))))
  (define client-rows
    (if (null? clients) "<tr><td colspan=\"5\" class=\"muted\">暂无客户端。</td></tr>"
        (apply string-append
               (for/list ([c (in-list clients)]) (admin-client-row c csrf)))))
  (define audit-rows
    (if (null? audits) "<tr><td colspan=\"4\" class=\"muted\">暂无记录。</td></tr>"
        (apply string-append
               (for/list ([a (in-list audits)])
                 (format "<tr><td>~a</td><td>~a</td><td>~a</td><td class=\"muted\">~a</td></tr>"
                         (utc-stamp (hash-ref a 'at))
                         (html-escape (hash-ref a 'kind))
                         (html-escape (or (hash-ref a 'account-id #f) "—"))
                         (html-escape (or (hash-ref a 'detail #f) "—")))))))
  (page-html
   "管理后台"
   (string-append
    "<main class=\"card wide\">"
    "<h1>管理后台</h1>"
    "<p class=\"sub\">" (html-escape admin-email) " · <a href=\"/admin/logout\">退出登录</a></p>"
    (notice-html notice)
    "<h2>账号</h2>"
    "<table><thead><tr><th>邮箱</th><th>已验证</th><th>已禁用</th>"
    "<th>管理员</th><th>操作</th></tr></thead><tbody>"
    account-rows "</tbody></table>"
    "<p class=\"hint\">新增账号、改邮箱、发验证码、轮换密钥请用 signetctl；"
    "后台只做封禁、解禁与删除。管理员标记只能在 CLI 设置。</p>"
    "<h2>客户端</h2>"
    "<table><thead><tr><th>client_id</th><th>scope</th><th>redirect_uris</th>"
    "<th>有密钥</th><th>操作</th></tr></thead><tbody>"
    client-rows "</tbody></table>"
    "<p class=\"hint\">scope 是这个客户端能申请的完整清单：授权码流程只能申请其中的子集，"
    "机器调用者（client_credentials）也只能在其中取值。删除客户端会一并清掉它的授权码、"
    "访问令牌并撤销它的 refresh 族。</p>"
    (admin-client-add-form csrf)
    "<h2>最近审计</h2>"
    "<table><thead><tr><th>时间</th><th>类型</th><th>账号</th>"
    "<th>详情</th></tr></thead><tbody>"
    audit-rows "</tbody></table>"
    "</main>")))

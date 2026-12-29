#lang racket/base

;; SQLite storage for signet: schema v1 (accounts, email codes,
;; login-throttle counters, audit events, OIDC clients). The store is
;; the only module that talks SQL; everything above it sees plain
;; values and total functions. Concurrency is serialized through a
;; connection semaphore (SQLite single-writer reality; the family
;; precedent runs one process per database).

(require racket/contract racket/string
         db)

(provide
 (contract-out
  [open-store! (->* (string?) (#:log-sql? boolean?) store?)]
  [store? (-> any/c boolean?)]
  [call/store
   (-> store? (-> any) any)]
  [store-account-add!
   (-> store? string? (or/c string? #f) exact-nonnegative-integer?)]
  [store-account-by-email
   (-> store? string? (or/c account? #f))]
  [store-account-by-id
   (-> store? exact-nonnegative-integer? (or/c account? #f))]
  [store-account-set-password-hash!
   (-> store? exact-nonnegative-integer? string? void?)]
  [store-account-set-email-verified!
   (-> store? exact-nonnegative-integer? void?)]
  [store-account-set-disabled!
   (-> store? exact-nonnegative-integer? boolean? void?)]
  [account? (-> any/c boolean?)]
  [account-id (-> account? exact-nonnegative-integer?)]
  [account-email (-> account? string?)]
  [account-email-verified? (-> account? boolean?)]
  [account-password-hash (-> account? (or/c string? #f))]
  [account-disabled? (-> account? boolean?)]
  [store-code-add!
   (-> store? exact-nonnegative-integer? string? string? exact-nonnegative-integer? void?)]
  [store-code-consume!
   (-> store? exact-nonnegative-integer? string? string? exact-nonnegative-integer? boolean?)]
  [store-throttle-hit!
   (-> store? string? exact-nonnegative-integer? exact-nonnegative-integer? exact-nonnegative-integer?)]
  [store-throttle-reset!
   (-> store? string? void?)]
  [store-audit-add!
   (-> store? string? (or/c exact-nonnegative-integer? #f) (or/c string? #f) void?)]
  [store-client-add!
   (-> store? string? (listof string?) void?)]
  [store-client-lookup
   (-> store? string? (or/c client? #f))]
  [client? (-> any/c boolean?)]
  [client-id (-> client? string?)]
  [client-redirect-uris (-> client? (listof string?))]))

;; --- schema -----------------------------------------------------------

(define schema-v1
  '("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"
    "INSERT OR IGNORE INTO schema_version (version) VALUES (1)"
    ;; stable numeric row ids; emails are unique and lowercased
    "CREATE TABLE IF NOT EXISTS account (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       email TEXT NOT NULL UNIQUE,
       email_verified INTEGER NOT NULL DEFAULT 0,
       password_hash TEXT,
       disabled INTEGER NOT NULL DEFAULT 0,
       created_at INTEGER NOT NULL)"
    ;; purpose: signup | reset ; code stored hashed (sha256 of code+salt)
    "CREATE TABLE IF NOT EXISTS email_code (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       account_id INTEGER NOT NULL REFERENCES account(id),
       purpose TEXT NOT NULL,
       code_hash TEXT NOT NULL,
       expires_at INTEGER NOT NULL,
       used_at INTEGER,
       created_at INTEGER NOT NULL)"
    ;; key: 'a:<account-id>' or 'i:<ip>'
    "CREATE TABLE IF NOT EXISTS throttle (
       key TEXT PRIMARY KEY,
       count INTEGER NOT NULL,
       window_started INTEGER NOT NULL)"
    "CREATE TABLE IF NOT EXISTS audit (
       id INTEGER PRIMARY KEY AUTOINCREMENT,
       at INTEGER NOT NULL,
       kind TEXT NOT NULL,
       account_id INTEGER,
       detail TEXT)"
    "CREATE TABLE IF NOT EXISTS client (
       client_id TEXT PRIMARY KEY,
       redirect_uris TEXT NOT NULL)"
    "CREATE INDEX IF NOT EXISTS email_code_account ON email_code(account_id)"))

(struct store (db sema))
(struct account (id email email-verified password-hash disabled))
(struct client (id redirect-uris))

;; Predicates over the stored booleans (the struct accessors carry
;; the raw 0/1-converted booleans; these name the intent).
(define (account-email-verified? a) (account-email-verified a))
(define (account-disabled? a) (account-disabled a))

;; --- connection -------------------------------------------------------

(define (open-store! path #:log-sql? [log-sql? #f])
  (define db
    (sqlite3-connect #:database path #:mode 'create))
  (when log-sql?
    (query-exec db "PRAGMA journal_mode=WAL"))
  (for ([stmt (in-list schema-v1)])
    (query-exec db stmt))
  (define version
    (query-value db "SELECT MAX(version) FROM schema_version"))
  (unless (= version 1)
    (error 'open-store! "unsupported store schema version ~a" version))
  (store db (make-semaphore 1)))

;; Every statement runs under the connection semaphore: one writer,
;; no interleaved transactions.
(define (call/store st thunk)
  (call-with-semaphore (store-sema st) thunk))

(define (exec st sql . params)
  (call/store st (lambda () (apply query-exec (store-db st) sql params))))

(define (one st sql . params)
  (call/store st (lambda () (apply query-maybe-row (store-db st) sql params))))

;; --- accounts ---------------------------------------------------------

(define (row->account row)
  (define password-hash (vector-ref row 3))
  (account (vector-ref row 0)
           (vector-ref row 1)
           (= 1 (vector-ref row 2))
           (if (sql-null? password-hash) #f password-hash)
           (= 1 (vector-ref row 4))))

(define (store-account-add! st email password-hash)

  (exec st "INSERT INTO account (email, password_hash, created_at) VALUES (?, ?, ?)"
        (string-downcase (string-trim email))
        (or password-hash sql-null)
        (current-seconds))
  (query-value (store-db st) "SELECT last_insert_rowid()"))

(define (store-account-by-email st email)
  (define row
    (one st "SELECT id, email, email_verified, password_hash, disabled
              FROM account WHERE email = ?"
         (string-downcase (string-trim email))))
  (and row (row->account row)))

(define (store-account-by-id st id)
  (define row
    (one st "SELECT id, email, email_verified, password_hash, disabled
              FROM account WHERE id = ?" id))
  (and row (row->account row)))

(define (store-account-set-password-hash! st id hash)
  (exec st "UPDATE account SET password_hash = ? WHERE id = ?" hash id))

(define (store-account-set-email-verified! st id)
  (exec st "UPDATE account SET email_verified = 1 WHERE id = ?" id))

(define (store-account-set-disabled! st id disabled?)
  (exec st "UPDATE account SET disabled = ? WHERE id = ?" (if disabled? 1 0) id))

;; --- email codes ------------------------------------------------------

(define (store-code-add! st account-id purpose code-hash expires-at)
  (exec st "INSERT INTO email_code (account_id, purpose, code_hash, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?)"
        account-id purpose code-hash expires-at (current-seconds)))

;; Consume is atomic: the UPDATE only matches unused, unexpired rows
;; of the right purpose, so concurrent redemptions cannot double-spend.
(define (store-code-consume! st account-id purpose code-hash now)
  (= 1
     (query-exec-count
      st
      "UPDATE email_code SET used_at = ?
        WHERE id = (SELECT id FROM email_code
                     WHERE account_id = ? AND purpose = ? AND code_hash = ?
                       AND used_at IS NULL AND expires_at > ?
                     ORDER BY id DESC LIMIT 1)"
      now account-id purpose code-hash now)))

;; query-exec-count helper: sqlite3_changes after the update.
(define (query-exec-count st sql . params)
  (call/store
   st
   (lambda ()
     (apply query-exec (store-db st) sql params)
     (query-value (store-db st) "SELECT changes()"))))

;; --- throttle ---------------------------------------------------------

;; Sliding-ish window: a fresh window starts when the recorded window
;; is older than window-seconds. Returns the hit count after this one.
(define (store-throttle-hit! st key window-seconds limit)
  (define now (current-seconds))
  (call/store
   st
   (lambda ()
     (define row
       (query-maybe-row (store-db st)
                        "SELECT count, window_started FROM throttle WHERE key = ?" key))
     (cond
       [(not row)
        (query-exec (store-db st)
                    "INSERT INTO throttle (key, count, window_started) VALUES (?, 1, ?)"
                    key now)
        1]
       [(> (- now (vector-ref row 1)) window-seconds)
        (query-exec (store-db st)
                    "UPDATE throttle SET count = 1, window_started = ? WHERE key = ?"
                    now key)
        1]
       [else
        (query-exec (store-db st)
                    "UPDATE throttle SET count = count + 1 WHERE key = ?" key)
        (add1 (vector-ref row 0))]))))

(define (store-throttle-reset! st key)
  (exec st "DELETE FROM throttle WHERE key = ?" key))

;; --- audit ------------------------------------------------------------

(define (store-audit-add! st kind account-id detail)
  (exec st "INSERT INTO audit (at, kind, account_id, detail) VALUES (?, ?, ?, ?)"
        (current-seconds) kind
        (or account-id sql-null)
        (or detail sql-null)))

;; --- clients ----------------------------------------------------------

(define (store-client-add! st client-id redirect-uris)
  (exec st "INSERT INTO client (client_id, redirect_uris) VALUES (?, ?)"
        client-id (string-join redirect-uris " ")))

(define (store-client-lookup st client-id)
  (define row
    (one st "SELECT client_id, redirect_uris FROM client WHERE client_id = ?"
         client-id))
  (and row
       (client (vector-ref row 0)
               (string-split (vector-ref row 1) " "))))

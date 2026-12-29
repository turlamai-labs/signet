#lang racket/base

;; Throwaway SQLite database paths for tests and examples on every
;; host platform. SQLite journals are path-based, so the file must
;; stay put while the connection lives; a unique name under the system
;; temporary directory keeps parallel runs from colliding.
(require racket/file)

(provide fresh-db-path)

(define (fresh-db-path stem)
  (path->string (make-temporary-file (string-append stem "-~a.db"))))

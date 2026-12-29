#lang info

(define name "signet")
(define collection 'multi)
(define version "0.2")
(define pkg-desc "Family identity provider: accounts, credentials, OIDC facade")
(define pkg-authors '(turlamai))
(define license 'Apache-2.0)

;; Tests ship inside this package, so their requirements are runtime
;; deps (jose/oidc-client precedent). sqlite comes in via db-lib +
;; sqlite-table.
(define deps '(["base" #:version "9.0"] "net-lib" "db-lib" "rackunit-lib"
               "web-server-lib"
               ["jose" #:version "0.3"] ["oidc-client" #:version "0.4"]))
(define build-deps '("racket-doc" "scribble-lib"))

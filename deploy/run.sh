#!/bin/sh
# Zero-compile signet launcher: collections ride in the tree; the
# server never runs raco. -S takes the collection PARENT (the
# directory that contains signet/, jose/, oidc-client/), one path
# covering all three.
DIR="$(cd "$(dirname "$0")" && pwd)"
exec /opt/racket/bin/racket \
  -S "$DIR/collections" \
  -e '(require (submod signet/service main))'

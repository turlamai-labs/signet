#!/bin/sh
# Store administration through the library's own APIs (no SQL). The
# ../ resolves through the admin/ copy only; a copy at the tree root
# would resolve its .. through the current symlink into /opt/signet.
DIR="$(cd "$(dirname "$0")/.." && pwd)"
exec /opt/racket/bin/racket \
  -S "$DIR/collections" \
  "$DIR/examples/signetctl.rkt" "$@"

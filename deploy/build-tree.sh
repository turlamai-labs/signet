#!/bin/bash
# Assemble the zero-compile release tree for the production host.
#
# On a CI runner matching the host exactly (Linux x86_64, Racket 9.0)
# it also precompiles bytecode, so the server loads .zo instead of
# parsing sources on every cold start. The server itself never runs
# raco — the iron law holds; compilation happens here only.
#
# Usage:  JOSE_COLLECTION_DIR=... OIDC_COLLECTION_DIR=... \
#         bash deploy/build-tree.sh [output-dir]   (default dist/signet-tree)
#         SKIP_COMPILE=1 ...   # source-only tree (e.g. local smoke on a Mac)
set -euo pipefail
cd "$(dirname "$0")/.."

JOSE_DIR=${JOSE_COLLECTION_DIR:-../jose/jose}
OIDC_DIR=${OIDC_COLLECTION_DIR:-../oidc-client/oidc-client}
OUT=${1:-dist/signet-tree}

for d in "$JOSE_DIR" "$OIDC_DIR"; do
  test -d "$d" || { echo "missing dependency collection: $d" >&2; exit 1; }
done

rm -rf "$OUT"
mkdir -p "$OUT/collections" "$OUT/admin" "$OUT/examples"
cp -R signet "$OUT/collections/signet"
cp -R "$JOSE_DIR" "$OUT/collections/jose"
cp -R "$OIDC_DIR" "$OUT/collections/oidc-client"
cp deploy/run.sh "$OUT/run.sh"
cp deploy/signetctl.sh "$OUT/signetctl.sh"
cp deploy/signetctl.sh "$OUT/admin/signetctl.sh"
cp deploy/verify-id-token.rkt "$OUT/admin/verify-id-token.rkt"
cp examples/signetctl.rkt examples/signet-quickstart.rkt "$OUT/examples/"
chmod +x "$OUT/run.sh" "$OUT/signetctl.sh" "$OUT/admin/signetctl.sh"

# never ship stale bytecode from a previous build or the platform
find "$OUT" -name compiled -type d -exec rm -rf {} + 2>/dev/null || true

if [ "${SKIP_COMPILE:-0}" != "1" ]; then
  # Preceded by the tree's collections dir, trailing colon keeps the
  # installation defaults — the same resolution the launcher's -S
  # gives at run time.
  ( cd "$OUT" && PLTCOLLECTS="$PWD/collections:" \
      find collections -name '*.rkt' -print0 | xargs -0 -n 64 raco make )
  ZOS=$(find "$OUT" -name '*.zo' | wc -l)
  test "$ZOS" -gt 0 || { echo "compile produced no .zo" >&2; exit 1; }
fi

# Smoke the assembled tree before it leaves this machine: the form
# must render (module path is the collection path, no .rkt suffix).
( cd "$OUT" && racket -S collections \
    -e '(require (prefix-in h: signet/http))
        (unless (string-contains? (h:login-form-html "/a" "r") "账号登录")
          (error "smoke"))' >/dev/null )

tar -C "$OUT" -czf "$OUT.tgz" .
echo "tree: $OUT.tgz ($(find "$OUT" -name '*.zo' | wc -l) zo files)"

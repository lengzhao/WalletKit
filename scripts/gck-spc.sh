#!/usr/bin/env bash
# Build against a sibling GoChainKit without changing either module's pins.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
chain=${GOCHAINKIT_SRC:-"$root/../GoChainKit"}
chain=$(cd "$chain" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/walletkit-spc.XXXXXX")
trap 'rm -f "$work/go.work" "$work/go.work.sum"; rmdir "$work"' EXIT
(cd "$work" && GOWORK=off go work init "$chain" "$root" "$root/chains/gochainkit" "$root/examples/gck")
export GOWORK="$work/go.work"
cd "$root/examples/gck"
case ${1:-test} in
  test)
    go vet -tags spccontracts ./...
    go test -race -count=1 -tags spccontracts -v ./...
    ;;
  build)
    go build -tags spccontracts -o "${2:?supply an absolute output path}" .
    ;;
  run) go run -tags spccontracts . ;;
  *) echo 'usage: scripts/gck-spc.sh [test|build /absolute/output|run]' >&2; exit 2 ;;
esac

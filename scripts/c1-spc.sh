#!/usr/bin/env bash
# Build against a sibling GoChainKit without changing either module's pins.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
chain=${GOCHAINKIT_SRC:-"$root/../GoChainKit"}
chain=$(cd "$chain" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/walletkit-spc.XXXXXX")
trap 'rm -f "$work/go.work" "$work/go.work.sum"; rmdir "$work"' EXIT
(cd "$work" && GOWORK=off go work init "$chain" "$root" "$root/chains/gochainkit" "$root/examples/c1")
export GOWORK="$work/go.work"
cd "$root/examples/c1"
tags=spccontracts
if [[ ${GCK_SPC_DISPLAY:-0} == 1 ]]; then tags+=,gckdisplay; fi
case ${1:-test} in
  test)
    go vet -tags "$tags" ./...
    go test -race -count=1 -tags "$tags" -v ./...
    ;;
  build)
    go build -tags "$tags" -o "${2:?supply an absolute output path}" .
    ;;
  run) go run -tags "$tags" . ;;
  *) echo 'usage: scripts/c1-spc.sh [test|build /absolute/output|run]' >&2; exit 2 ;;
esac

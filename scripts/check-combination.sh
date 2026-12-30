#!/usr/bin/env bash
set -euo pipefail
if [[ $# == 1 && $1 == released ]]; then
  chain=
elif [[ $# == 2 && $1 == source ]]; then
  chain=$(cd "$2" && pwd -P)
else
  echo "usage: scripts/check-combination.sh released | source PATH_TO_GOCHAINKIT" >&2
  exit 2
fi
cd "$(dirname "$0")/.."
source scripts/modules.sh
for module in "${modules[@]}"; do check_manifest "$module"; done
if [[ -n $chain ]]; then
  check_manifest "$chain"
  if [[ $(cd "$chain" && go list -m) != github.com/lengzhao/GoChainKit ]]; then
    echo 'Expected the GoChainKit module root' >&2
    exit 1
  fi
  tmp=$(mktemp -d)
  trap 'rm -f "$tmp/go.work" "$tmp/go.work.sum"; rmdir "$tmp"' EXIT
  export GOWORK="$tmp/go.work"
  go work init "${modules[@]}" "$chain"
  go list -m -f '{{.Path}} => {{.Dir}}'
  # Exercise the reverse edge: GoChainKit consumes WalletKit signing.
  (cd "$chain" && go build ./... && go test ./model/utxo ./protocol/kv ./wallet/... ./cmd/explorer)
fi
for module in "${modules[@]}"; do
  (
    cd "$module"
    echo "Testing $module ($1)"
    go test -count=1 ./...
  )
done

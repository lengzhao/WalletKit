#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1-all}
if [[ $# -gt 1 || ! $mode =~ ^(static|test|all)$ ]]; then
  echo "usage: scripts/check.sh [static|test|all]" >&2
  exit 2
fi
export GOWORK=off
bash scripts/modules.sh

if [[ $mode != test ]]; then
  unformatted=$(gofmt -l .)
  if [[ -n $unformatted ]]; then
    printf 'Run gofmt on:\n%s\n' "$unformatted" >&2
    exit 1
  fi
  go mod verify
  go vet ./...
  staticcheck ./...
fi

if [[ $mode != static ]]; then
  go test -race -count=1 ./...
  go run ./examples/transfer
  node --test scripts/check.test.mjs
fi
if [[ $mode == test ]]; then exit 0; fi

# The shared custody and proof packages must build without a chain, browser or RPC.
deps=$(go list -deps ./cap/... ./keystore/... ./signer/... ./spc)
if grep -E '^(net/http$|github.com/go-webauthn/|github.com/lengzhao/WalletKit/passkey)' <<< "$deps"; then
  echo 'Unexpected chain, browser or transport dependency in WalletKit signing core' >&2
  exit 1
fi

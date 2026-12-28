#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off
modules=$(find . -type d \( -name vendor -o -name .git -o -name node_modules \) -prune -o -name go.mod -print)
while IFS= read -r file; do
  (
    cd "${file%/*}"
    echo "Checking $file"
    go mod verify
    go vet ./...
    go test -race -count=1 ./...
  )
done <<< "$modules"

# Offline signing must not pull in transport or browser authorization.
deps=$(cd chains/gochainkit && go list -deps .)
if grep -E '^(net/http$|github.com/go-webauthn/|github.com/lengzhao/(GoChainKit/client/|WalletKit/passkey$))' <<< "$deps"; then
  echo 'Unexpected offline signing dependency' >&2
  exit 1
fi

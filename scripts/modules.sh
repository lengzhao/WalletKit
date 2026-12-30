#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off
# A nested module would disappear from the root build and test graph.
nested=$(find . -type d \( -name vendor -o -name .git -o -name node_modules \) -prune -o -name go.mod ! -path ./go.mod -print)
if [[ -n "$nested" ]]; then
  echo "Unexpected nested module: $nested" >&2
  exit 1
fi

# Inspect the declarations, including unused and grouped replacements.
go mod edit -json | node -e '
  const mod = JSON.parse(require("fs").readFileSync(0, "utf8"))
  const name = mod.Module.Path
  for (const {Old, New} of mod.Replace || []) {
    if (!New.Version) throw Error(name + ": local replace " + Old.Path + " => " + New.Path)
  }
  for (const {Path} of [...(mod.Require || []), ...(mod.Replace || []).map(r => r.New)]) {
    if (/^github[.]com\/lengzhao\/(GoChainKit|WalletKit)(\/|$)/.test(Path)) throw Error(name + ": chain or sibling module " + Path)
  }
  console.log(name)
'
# Include all build tags, tests and testdata, which go list ./... can miss.
if grep -rEn --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor --include='*.go' '["`]github.com/lengzhao/GoChainKit(/|["`])' .; then
  echo 'Chain adapters belong to their host repository' >&2
  exit 1
fi

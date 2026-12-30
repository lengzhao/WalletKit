# Shared by check.sh and check-combination.sh. Run from the WalletKit root.
export GOWORK=off
modules=()
files=$(find . -type d \( -name vendor -o -name .git -o -name node_modules \) -prune -o -name go.mod -print | LC_ALL=C sort)
while IFS= read -r file; do
  modules+=("${file%/*}")
done <<< "$files"

check_manifest() (
  cd "$1"
  # Inspect the declarations, including unused and grouped replacements.
  go mod edit -json | node -e '
    const mod = JSON.parse(require("fs").readFileSync(0, "utf8"))
    const name = mod.Module.Path
    for (const {Old, New} of mod.Replace || []) {
      if (!New.Version) throw Error(name + ": local replace " + Old.Path + " => " + New.Path)
    }
    console.log(name, ...(mod.Require || []).filter(d => /^github\.com\/lengzhao\/(WalletKit|GoChainKit)(\/|$)/.test(d.Path)).map(d => d.Path + "@" + d.Version))
  '
)

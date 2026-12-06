#!/bin/sh
# Checks the trust anchors in directory $1 before they go into the image.
#
#   check-anchors.sh <dir>
#
# with the expected SHA-256 values in TRUST_ROOT_SHA256, TRUST_REGISTRIES_SHA256 and
# TRUST_WASM_KEYS_SHA256. The directory must hold exactly root.json, registries, wasm-keys
# and SHA256SUMS, all plain files (no links). Every line of SHA256SUMS that is not a
# comment must read `<64 lower-case hex>  <name>` with one of the three names, each name
# exactly once. Each file's SHA-256 is computed from its content and compared with both its
# line and its build argument. Runs under POSIX sh and busybox.
set -eu

die() { echo "trust anchors: $*" >&2; exit 1; }

dir=${1:?usage: check-anchors.sh <dir>}
cd "$dir" || die "no directory $dir"

names="root.json registries wasm-keys"

# Exactly the four files, nothing else (also no hidden files).
found=$(ls -A | LC_ALL=C sort | tr '\n' ' ')
[ "$found" != "SHA256SUMS " ] || die "no anchors pinned yet: no image without a real root"
[ "$found" = "SHA256SUMS registries root.json wasm-keys " ] ||
  die "the directory must hold exactly SHA256SUMS, registries, root.json and wasm-keys (found: $found)"
for f in SHA256SUMS $names; do
  if [ -L "$f" ] || [ ! -f "$f" ]; then die "$f is not a plain file"; fi
  [ "$(wc -c < "$f")" -le 1048576 ] || die "$f is larger than 1 MiB"
done

# Strict lines.
pinned=0
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    '#'* | '') continue ;;
  esac
  printf '%s\n' "$line" | grep -Eq '^[0-9a-f]{64}  (root\.json|registries|wasm-keys)$' ||
    die "SHA256SUMS: line is not '<sha256>  <name>': $line"
  pinned=$((pinned + 1))
done < SHA256SUMS
[ "$pinned" -ne 0 ] || die "SHA256SUMS pins nothing yet: no image without a real root"
[ "$pinned" -eq 3 ] || die "SHA256SUMS must pin root.json, registries and wasm-keys once each"

expected() {
  case "$1" in
    root.json) printf '%s' "${TRUST_ROOT_SHA256:-}" ;;
    registries) printf '%s' "${TRUST_REGISTRIES_SHA256:-}" ;;
    wasm-keys) printf '%s' "${TRUST_WASM_KEYS_SHA256:-}" ;;
  esac
}

for f in $names; do
  n=$(grep -Ec "^[0-9a-f]{64}  $(printf '%s' "$f" | sed 's/\./\\./g')\$" SHA256SUMS || true)
  [ "$n" -eq 1 ] || die "SHA256SUMS must name $f exactly once"
  line=$(grep -E "^[0-9a-f]{64}  $(printf '%s' "$f" | sed 's/\./\\./g')\$" SHA256SUMS | cut -c1-64)
  have=$(sha256sum < "$f" | cut -c1-64)
  want=$(expected "$f")
  [ -n "$want" ] || die "no build argument with the SHA-256 of $f"
  [ "$have" = "$line" ] || die "$f does not match its line in SHA256SUMS"
  [ "$have" = "$want" ] || die "$f does not match its build argument"
done
echo "trust anchors: root.json, registries and wasm-keys match"

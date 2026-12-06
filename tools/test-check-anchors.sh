#!/bin/sh
# Cases for check-anchors.sh, run under POSIX sh and busybox (CI runs it in the build image).
#
#   test-check-anchors.sh <path of check-anchors.sh>
set -eu
check=${1:?usage: test-check-anchors.sh <check-anchors.sh>}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0

sum() { sha256sum < "$1" | cut -c1-64; }

setup() {
  rm -rf "$work/t"
  mkdir "$work/t"
  printf '{"test":true}\n' > "$work/t/root.json"
  printf 'registry.example.org/test/\n' > "$work/t/registries"
  printf '00\n' > "$work/t/wasm-keys"
  {
    echo "# test anchors"
    for f in root.json registries wasm-keys; do echo "$(sum "$work/t/$f")  $f"; done
  } > "$work/t/SHA256SUMS"
  TRUST_ROOT_SHA256=$(sum "$work/t/root.json")
  TRUST_REGISTRIES_SHA256=$(sum "$work/t/registries")
  TRUST_WASM_KEYS_SHA256=$(sum "$work/t/wasm-keys")
  export TRUST_ROOT_SHA256 TRUST_REGISTRIES_SHA256 TRUST_WASM_KEYS_SHA256
}

expect() {
  want=$1
  name=$2
  if sh "$check" "$work/t" > /dev/null 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then echo "ok   $name"; else echo "FAIL $name (got $got)"; fails=$((fails + 1)); fi
}

setup; expect pass "valid anchors"

setup; grep '^#' "$work/t/SHA256SUMS" > "$work/t/s"; mv "$work/t/s" "$work/t/SHA256SUMS"
expect fail "nothing pinned"

setup; echo x >> "$work/t/registries"; expect fail "changed file"

setup; TRUST_ROOT_SHA256=$(printf '%064d' 0); expect fail "wrong build argument"

setup; unset TRUST_WASM_KEYS_SHA256; expect fail "missing build argument"

# The bypass: the line names "root.json x", which holds the expected content, while
# root.json itself is foreign.
setup
cp "$work/t/root.json" "$work/t/root.json x"
printf '{"foreign":true}\n' > "$work/t/root.json"
sed -i "s/  root.json\$/  root.json x/" "$work/t/SHA256SUMS"
expect fail "name with a suffix"
rm -f "$work/t/root.json x"

setup; sed -i 's/  registries$/  registries /' "$work/t/SHA256SUMS"; expect fail "trailing space"

setup; sed -i 's/  wasm-keys$/ *wasm-keys/' "$work/t/SHA256SUMS"; expect fail "binary marker"

setup; echo "$(sum "$work/t/root.json")  root.json" >> "$work/t/SHA256SUMS"; expect fail "name twice"

setup; mv "$work/t/wasm-keys" "$work/t/wk"; ln -s wk "$work/t/wasm-keys"; expect fail "link"
rm -f "$work/t/wk"

setup; touch "$work/t/extra"; expect fail "extra file"

setup; touch "$work/t/.hidden"; expect fail "hidden file"

setup; rm "$work/t/registries"; expect fail "missing file"

setup; tr 'a-f' 'A-F' < "$work/t/SHA256SUMS" > "$work/t/s"; mv "$work/t/s" "$work/t/SHA256SUMS"
expect fail "upper-case sum"

[ "$fails" -eq 0 ] || { echo "$fails case(s) failed" >&2; exit 1; }
echo "all cases passed"

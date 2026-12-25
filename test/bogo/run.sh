#!/usr/bin/env bash
# BoGo, the TLS protocol tests of BoringSSL, against this package: a peer that breaks the rules on purpose, thousands of ways.
#   shim.xl        the program the runner starts, once per test
#   config.json    the tests that do not pass, each with its reason:
#                    scope    what the package leaves out on purpose or does not implement
#                    choice   the RFC allows what we do; the runner wants the other way
#                    alert    we refuse too, with another alert or at another point
#                    gap      something to fix; take the line out with the fix
# Tests that need a flag the shim does not know (DTLS, QUIC, early data, resumption of TLS 1.2, ...) are skipped. Any other test that fails, fails the run.
#   test/bogo/run.sh [xlc] [stdlib dir] [runner flags...]        needs git and go; for one test: -test NAME, with -include-disabled for
#                                                                a test in config.json
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
xlc=${1:-${XLC:-xlc}}
std=${2:-${XLANG_STD:?the stdlib directory: test/bogo/run.sh <xlc> <std> or XLANG_STD}}
shift $(($# < 2 ? $# : 2))
# The interface of the runner changes, so it is pinned (PORTING.md). After a new commit config.json has to be looked at again.
commit=9ad24e37bd811266de61a78e96e79b115c74ce1a
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$xlc" "$here/shim.xl" -M "std=$std" --import std -DfeatureDefaultAllocator=true -M "github.com/hasirciogluhq/xl-xls=$root/src" -O2 \
  -o "$work/shim"

git init -q "$work/boringssl"
cd "$work/boringssl"
git remote add origin https://github.com/google/boringssl.git
git sparse-checkout set --no-cone /go.mod /go.sum /ssl/test/runner/ /util/testresult/
git fetch -q --depth 1 --filter=blob:none origin "$commit"
git checkout -q FETCH_HEAD
cd ssl/test/runner
go test -c -o "$work/runner" .

status=0
"$work/runner" -shim-path "$work/shim" -shim-config "$here/config.json" -loose-errors -allow-unimplemented -pipe \
  -json-output "$work/result.json" "$@" >"$work/log" 2>&1 || status=$?
grep -vE '^(PASSED|UNIMPLEMENTED) ' "$work/log" | head -400 || true
count() { grep -c "^$1 " "$work/log" || true; }
passed=$(count PASSED)
echo "$passed passed, $(count FAILED) failed, $(count UNIMPLEMENTED) not implemented, $(grep -cE '"(scope|choice|alert|gap): ' "$here/config.json") in config.json"
[ "$passed" != 0 ] || status=1
exit $status

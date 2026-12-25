#!/usr/bin/env bash
# Builds and runs every test at -O0 and -O2, the two in parallel. What runs depends on the host:
#   everywhere      test/unit/*.test.xl; test/e2e/over.xl (TLS over a stream the program brings); test/e2e/client.xl against
#                   test/e2e/server.xl, with an RSA and an ECDSA certificate, TLS 1.3 and TLS 1.2
#                   test/e2e/config.xl: ALPN, certificates by name and of clients, alerts
#                   test/e2e/session.xl: resumed sessions, revoked certificates
#   with openssl    another implementation as the peer. test/e2e/retry.xl: a server that takes only P-256 or P-384;
#                   test/e2e/peer.xl: client certificates and ALPN in both roles; test/e2e/again.xl: resumption and OCSP stapling
#   Linux x86-64    test/e2e/bare/x86_64.xl: client and server in a kernel, booted in QEMU (built only when it is missing)
#   test/run.sh [xlc] [stdlib dir]        (defaults: $XLC, else `xlc` on PATH; $XLANG_STD)
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
# Git Bash on Windows: xlc is a Windows program and needs `D:/a/...`, not `/d/a/...`.
command -v cygpath >/dev/null 2>&1 && root=$(cygpath -m "$root")
xlc=${1:-${XLC:-xlc}}
std=${2:-${XLANG_STD:?the stdlib directory: test/run.sh <xlc> <std> or XLANG_STD}}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
e2e=$root/test/e2e
package=github.com/hasirciogluhq/xl-xls
export NO_COLOR=1

exe=
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) exe=.exe ;; esac

build() {  # source output flags...
  local src=$1 out=$2; shift 2
  "$xlc" "$src" -M "std=$std" --import std -DfeatureDefaultAllocator=true -M "$package=$root/src" "$@" -o "$out"
}

# Runs a command, keeps its output, and prints `ok` or `FAIL` with it.
check() {  # name command...
  local name=$1 out; shift
  if out=$("$@" 2>&1); then echo "ok   [$name]"; else echo "FAIL [$name]"; echo "$out" | tail -40; fi
}

program() {  # source name flags...
  local src=$1 name=$2; shift 2
  build "$src" "./$name$exe" "$@" && timeout 120 "./$name$exe"
}

# Waits up to 10 seconds for `text` in the file.
await() {  # file text
  local i
  for i in $(seq 100); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "no \"$2\":"; cat "$1"; return 1
}

pair() {  # name port flags...
  local name=$1 port=$2 server status; shift 2
  build "$e2e/server.xl" "./server-$name$exe" -D "tlsPort=$port" "$@" &&
    build "$e2e/client.xl" "./client-$name$exe" -D "tlsPort=$port" "$@" || return 1
  "./server-$name$exe" >"$name.log" 2>&1 &
  server=$!
  await "$name.log" "server: listening" && timeout 60 "./client-$name$exe"
  status=$?
  # The last request of the client ends the server; after a failure it is stopped here.
  [ $status = 0 ] || kill $server 2>/dev/null
  wait $server || status=1
  [ $status = 0 ] || cat "$name.log"
  return $status
}

retry() {  # port group flags...
  local port=$1 group=$2 server status; shift 2
  build "$e2e/retry.xl" "./retry-$group$exe" -D "tlsPort=$port" "$@" || return 1
  openssl s_server -accept "127.0.0.1:$port" -cert "$e2e/tls/ec.crt" -key "$e2e/tls/ec.key" -tls1_3 -groups "$group" -www \
    >"$group.log" 2>&1 &
  server=$!
  await "$group.log" ACCEPT && timeout 60 "./retry-$group$exe"
  status=$?
  kill $server 2>/dev/null
  [ $status = 0 ] || cat "$group.log"
  return $status
}

# Client certificates and ALPN: our client with a server that asks for one, and our server with a client that has one.
mutual() {  # port version flags...
  local port=$1 version=$2 server status; shift 2
  build "$e2e/peer.xl" "./peer-$port$exe" -D "tlsPort=$port" "$@" || return 1
  openssl s_server -accept "127.0.0.1:$port" -cert "$e2e/tls/one.crt" -key "$e2e/tls/one.key" -CAfile "$e2e/tls/authority.crt" \
    -Verify 2 -verify_return_error -alpn postgresql "$version" -www >"$port.log" 2>&1 &
  server=$!
  await "$port.log" ACCEPT && timeout 60 "./peer-$port$exe"
  status=$?
  kill $server 2>/dev/null
  [ $status = 0 ] || cat "$port.log"
  return $status
}

mutualServer() {  # port version flags...
  local port=$1 version=$2 server; shift 2
  build "$e2e/peer.xl" "./peer-$port$exe" -D "tlsPort=$port" -D peerServer=1 "$@" || return 1
  "./peer-$port$exe" >"$port.log" 2>&1 &
  server=$!
  await "$port.log" ACCEPT || return 1
  { echo hello; sleep 1; } | timeout 20 openssl s_client -connect "127.0.0.1:$port" -servername localhost -CAfile "$e2e/tls/authority.crt" \
    -verify_return_error -cert "$e2e/tls/ada.crt" -key "$e2e/tls/ada.key" -alpn h2,postgresql "$version" >"$port.client" 2>&1
  wait $server && grep -q "ALPN protocol: postgresql" "$port.client" && return 0
  cat "$port.log" "$port.client"
  return 1
}

# One text of test/unit/x509/revoked.xl.
fixture() { printf -- "$(sed -n "s/^export const $1: str = \"\(.*\)\"\$/\1/p" "$root/test/unit/x509/revoked.xl")"; }

# Resumption and OCSP stapling: our client with a server that does both, and our server with a client that does.
again() {  # port version flags...
  local port=$1 version=$2 server status; shift 2
  build "$e2e/again.xl" "./again-$port$exe" -D "tlsPort=$port" "$@" || return 1
  fixture server >"$port.crt"; fixture serverKey >"$port.key"; fixture ocspGood | sed /---/d | openssl base64 -d >"$port.der"
  openssl s_server -accept "127.0.0.1:$port" -cert "$port.crt" -key "$port.key" -status_file "$port.der" "$version" -www >"$port.log" 2>&1 &
  server=$!
  await "$port.log" ACCEPT && timeout 60 "./again-$port$exe"
  status=$?
  kill $server 2>/dev/null
  [ $status = 0 ] || cat "$port.log"
  return $status
}

againServer() {  # port version flags...
  local port=$1 version=$2 server reused=Reused; shift 2
  [ "$version" = -tls1_3 ] || reused=New
  build "$e2e/again.xl" "./again-$port$exe" -D "tlsPort=$port" -D peerServer=1 "$@" || return 1
  fixture ca >"$port.ca"
  timeout 60 "./again-$port$exe" >"$port.log" 2>&1 &
  server=$!
  await "$port.log" ACCEPT || return 1
  local common=(-connect "127.0.0.1:$port" -servername localhost -CAfile "$port.ca" -verify_return_error "$version")
  { echo hello; sleep 1; } | timeout 20 openssl s_client "${common[@]}" -status -sess_out "$port.session" >"$port.first" 2>&1
  [ "$version" != -tls1_3 ] || common+=(-sess_in "$port.session")
  { echo hello; sleep 1; } | timeout 20 openssl s_client "${common[@]}" >"$port.second" 2>&1
  wait $server && grep -q "OCSP Response Status: successful" "$port.first" && grep -q "^$reused, TLS" "$port.second" && return 0
  cat "$port.log" "$port.first" "$port.second"
  return 1
}

kernel() {
  "$xlc" "$e2e/bare/x86_64.xl" -M "std=$std" -M "$package=$root/src" -DfeatureDefaultAllocator=true --target x86_64-unknown-none "$@" \
    -o kernel || return 1
  command -v qemu-system-x86_64 >/dev/null || { echo "no qemu-system-x86_64: built, not booted" >&2; return 0; }
  timeout 120 qemu-system-x86_64 -cpu max -m 256 -kernel kernel -display none -serial stdio -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=4
  [ $? = 33 ]
}

level() {  # -O0 or -O2, in its own directory; first port
  local o=$1 port=$2
  cd "$work/$o" || return
  local t
  for t in tls path revocation; do check "unit $t $o" program "$root/test/unit/$t.test.xl" "$t" "$o"; done
  check "configurations $o" program "$e2e/config.xl" config "$o"
  check "sessions and revocations $o" program "$e2e/session.xl" session "$o"
  check "over a stream $o" program "$e2e/over.xl" over "$o"
  check "client and server, RSA $o" pair rsa "$port" "$o"
  check "client and server, ECDSA $o" pair ec $((port + 1)) "$o" -D tlsEc=1
  check "client and server, RSA, TLS 1.2 $o" pair rsa12 $((port + 2)) "$o" -D tls12=1
  check "client and server, ECDSA, TLS 1.2 $o" pair ec12 $((port + 3)) "$o" -D tlsEc=1 -D tls12=1
  if [ -z "$exe" ] && command -v openssl >/dev/null; then
    check "HelloRetryRequest P-256 $o" retry $((port + 4)) P-256 "$o"
    check "HelloRetryRequest P-384 $o" retry $((port + 5)) P-384 "$o"
    check "client certificate $o" mutual $((port + 6)) -tls1_3 "$o"
    check "client certificate, RSA, TLS 1.2 $o" mutual $((port + 7)) -tls1_2 "$o" -D tls12=1 -D rsa=1
    check "client certificate at the server $o" mutualServer $((port + 8)) -tls1_3 "$o"
    check "client certificate at the server, TLS 1.2 $o" mutualServer $((port + 9)) -tls1_2 "$o"
    check "resumption and a stapled response $o" again $((port + 10)) -tls1_3 "$o"
    check "a stapled response, TLS 1.2 $o" again $((port + 11)) -tls1_2 "$o" -D tls12=1
    check "resumption and a stapled response at the server $o" againServer $((port + 12)) -tls1_3 "$o"
    check "a stapled response at the server, TLS 1.2 $o" againServer $((port + 13)) -tls1_2 "$o" -D tls12=1
  fi
  [ "$(uname -sm)" = "Linux x86_64" ] || return
  if [ -f "$std/sys/bare.xl" ]; then check "kernel $o" kernel "$o"
  else echo "skip [kernel $o]: this stdlib has no std/sys/bare"; fi
}

mkdir "$work/-O0" "$work/-O2"
level -O0 14433 >"$work/-O0.log" 2>&1 &
level -O2 14453 >"$work/-O2.log" 2>&1 &
wait
cat "$work/-O0.log" "$work/-O2.log"
passed=$(cat "$work"/-O?.log | grep -c '^ok ')
if grep -q '^FAIL' "$work"/-O?.log || [ "$passed" = 0 ]; then echo "failed"; exit 1; fi
echo "$passed passed"

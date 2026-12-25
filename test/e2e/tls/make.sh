#!/usr/bin/env bash
# Writes people.xl: the certificates of config.xl and peer.xl with their keys, and the ones the peer in run.sh needs as files. Needs
# openssl, which only makes the test data: run it again after a change here and commit the result. The keys are public; they are for
# tests only. The certificates are valid for 20 years from the day this runs.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
P256="ec -pkeyopt ec_paramgen_curve:P-256"
P384="ec -pkeyopt ec_paramgen_curve:P-384"

# cert NAME ISSUER ALGORITHM EXTENSION...    (ISSUER = NAME: self-signed)
cert() {
  local name=$1 issuer=$2 algorithm=$3; shift 3
  local by=(-CA "$issuer.crt" -CAkey "$issuer.key" -CAcreateserial); [ "$name" = "$issuer" ] && by=(-signkey "$name.key")
  printf '%s\n' "$@" >"$name.ext"
  openssl req -new -newkey $algorithm -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=$name" 2>/dev/null
  openssl x509 -req -in "$name.csr" "${by[@]}" -days 7305 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
}

cert authority authority "$P256" "basicConstraints=critical,CA:TRUE"
cert stranger stranger "$P256" "basicConstraints=critical,CA:TRUE"
cert one authority rsa:2048 "subjectAltName=DNS:one.example,DNS:localhost" "extendedKeyUsage=serverAuth"
cert two authority "$P256" "subjectAltName=DNS:*.two.example" "extendedKeyUsage=serverAuth"
cert ada authority "$P256" "extendedKeyUsage=clientAuth"
cert alan authority rsa:2048 "extendedKeyUsage=clientAuth"
cert grace authority "$P384" "extendedKeyUsage=clientAuth"
cert mallory stranger "$P256" "extendedKeyUsage=clientAuth"

line() { awk '{printf "%s\\n", $0}' "$1"; }
{
  echo '// Made by make.sh: certificates and keys of tests. The keys are public.'
  for n in authority one two ada alan grace mallory; do
    printf 'export const %s: str = "%s"\n' "$n" "$(line "$n.crt")"
    [ "$n" = authority ] || printf 'export const %sKey: str = "%s"\n' "$n" "$(line "$n.key")"
  done
} >"$here/people.xl"
for n in authority one ada; do cp "$n.crt" "$here/$n.crt"; done
for n in one ada; do cp "$n.key" "$here/$n.key"; done

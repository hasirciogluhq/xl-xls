#!/usr/bin/env bash
# Writes revoked.xl: certificates with CRLs and OCSP responses about them, for revocation.test.xl and test/e2e/session.xl. Needs openssl,
# which only makes the test data: run it again after a change here and commit the result. All is valid until 2045. The responses start at
# the moment they are made, which is `made` in the fixture.
set -eu
out=$(cd "$(dirname "$0")" && pwd)/revoked.xl
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
CA="basicConstraints=critical,CA:TRUE"
HOST="subjectAltName=DNS:localhost"
from=20250101000000Z
until=20450101000000Z

cat >template <<'N'
[ca]
default_ca = d
[d]
database = INDEX
new_certs_dir = .
rand_serial = yes
policy = p
unique_subject = no
default_md = sha256
[p]
commonName = supplied
[point]
issuingDistributionPoint = critical,@pointNames
[pointNames]
fullname = URI:http://crl.example/a
[users]
issuingDistributionPoint = critical,@usersOnly
[usersOnly]
onlyuser = TRUE
[cas]
issuingDistributionPoint = critical,@casOnly
[casOnly]
onlyCA = TRUE
[some]
issuingDistributionPoint = critical,@someReasons
[someReasons]
onlysomereasons = keyCompromise
[delta]
2.5.29.27 = critical,ASN1:INTEGER:1
N

# cert NAME ISSUER EXTENSION...    (ISSUER = NAME: self-signed; $SUBJECT: another name)
cert() {
  local name=$1 issuer=$2; shift 2
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=${SUBJECT:-$name}" 2>/dev/null
  printf '%s\n' "$@" >"$name.ext"
  local by=(-cert "$issuer.crt" -keyfile "$issuer.key"); [ "$name" = "$issuer" ] && by=(-selfsign -keyfile "$name.key")
  [ -f "$issuer.index" ] || : >"$issuer.index"
  sed "s/INDEX/$issuer.index/" template >"$issuer.cnf"
  openssl ca -batch -notext -config "$issuer.cnf" "${by[@]}" -in "$name.csr" -startdate $from -enddate $until -extfile "$name.ext" \
    -out "$name.crt" 2>"$name.log" || { cat "$name.log" >&2; exit 1; }
}

revoke() { openssl ca -config "$1.cnf" -cert "$1.crt" -keyfile "$1.key" -revoke "$2.crt" 2>/dev/null; }

# crl NAME ISSUER [EXTENSIONS]
crl() {
  openssl ca -gencrl -config "$2.cnf" -cert "$2.crt" -keyfile "$2.key" -crl_lastupdate $from -crl_nextupdate "${UNTIL:-$until}" \
    ${3:+-crlexts "$3"} -out "$1.crl" 2>/dev/null
}

# ocsp NAME ABOUT SIGNER [options]
ocsp() {
  local name=$1 about=$2 signer=$3; shift 3
  openssl ocsp -index ca.index -CA ca.crt -rsigner "$signer.crt" -rkey "$signer.key" "$@" -issuer ca.crt -cert "$about.crt" -ndays "${DAYS:-6000}" \
    -noverify -respout "$name.der" >/dev/null 2>&1
  { echo "-----BEGIN OCSP RESPONSE-----"; openssl base64 -in "$name.der"; echo "-----END OCSP RESPONSE-----"; } >"$name.ocsp"
}

cert ca ca "$CA" "keyUsage=critical,keyCertSign,cRLSign"
cert server ca "$HOST" "extendedKeyUsage=serverAuth"
cert gone ca "$HOST" "extendedKeyUsage=serverAuth"
cert promise ca "$HOST" "extendedKeyUsage=serverAuth" "tlsfeature=status_request"
cert pointed ca "$HOST" "crlDistributionPoints=URI:http://crl.example/a"
cert alice ca "extendedKeyUsage=clientAuth"
cert bob ca "extendedKeyUsage=clientAuth"
cert middle ca "$CA" "keyUsage=critical,keyCertSign"
cert below middle "$HOST"
cert responder ca "extendedKeyUsage=OCSPSigning" "keyUsage=digitalSignature"
cert impostor ca "extendedKeyUsage=serverAuth"
SUBJECT=ca cert twin twin "$CA"
# `middle` may not sign CRLs
crl silent middle
crl none ca
# the CA of the same name knows the same certificates
cp ca.index twin.index
for name in gone bob middle; do revoke ca $name; done
revoke twin server
crl listed ca
crl point ca point
crl users ca users
crl cas ca cas
crl some ca some
crl delta ca delta
crl forged twin
UNTIL=20250601000000Z crl old ca

ocsp good server ca
ocsp good256 server ca -rmd sha256
ocsp revoked gone ca
ocsp kept promise responder
ocsp delegated server responder
ocsp unfit server impostor
ocsp stranger server twin

{
  echo '// Made by revoked.sh: certificates, CRLs and OCSP responses for revocation.test.xl and test/e2e/session.xl.'
  echo "export const made: i64 = $(date +%s)"
  put() { printf 'export const %s: str = "%s"\n' "$1" "$(awk '{printf "%s\\n", $0}' "$2")"; }
  for f in *.crt; do put "${f%.crt}" "$f"; done
  for n in server gone promise alice bob; do put "${n}Key" "$n.key"; done
  for f in *.crl; do n=${f%.crl}; put "crl$(echo "${n:0:1}" | tr a-z A-Z)${n:1}" "$f"; done
  for f in *.ocsp; do n=${f%.ocsp}; put "ocsp$(echo "${n:0:1}" | tr a-z A-Z)${n:1}" "$f"; done
} >"$out"
grep -c 'export const' "$out"

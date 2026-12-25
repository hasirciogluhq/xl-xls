#!/usr/bin/env bash
# Writes fixture.xl: the certificates of path.test.xl, as PEM strings. Needs openssl, which only makes the test data: run it again after
# a change here and commit the result. The dates are fixed around the time the test uses, so the fixture never expires.
set -eu
out=$(cd "$(dirname "$0")" && pwd)/fixture.xl
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
P256="ec -pkeyopt ec_paramgen_curve:P-256"
CA="basicConstraints=critical,CA:TRUE"
SIGN="keyUsage=critical,keyCertSign"
HOST="subjectAltName=DNS:www.example.com"
from=20250101000000Z
until=20450101000000Z

cat >ca.cnf <<'N'
[ca]
default_ca = d
[d]
new_certs_dir = .
database = index.txt
rand_serial = yes
policy = p
unique_subject = no
[p]
organizationName = optional
commonName = supplied
N

key() { openssl req -new -newkey $2 -nodes -keyout "$1.key" -out "$1.csr" -subj "${SUBJECT:-/CN=$1}" 2>/dev/null; }
# cert NAME ISSUER ALGORITHM EXTENSION...    (ISSUER = NAME: self-signed; options for openssl in $OPTIONS)
cert() {
  local name=$1 issuer=$2 algorithm=$3; shift 3
  [ -f "$name.key" ] || key "$name" "$algorithm"
  printf '%s\n' "$@" >"$name.ext"
  local by=(-cert "$issuer.crt" -keyfile "$issuer.key"); [ "$name" = "$issuer" ] && by=(-selfsign -keyfile "$name.key")
  : >index.txt
  openssl ca -batch -notext -config ca.cnf "${by[@]}" -in "$name.csr" -startdate "${FROM:-$from}" -enddate "${UNTIL:-$until}" \
    -extfile "$name.ext" ${OPTIONS:--md sha256} -out "$name.crt" 2>"$name.log" || { cat "$name.log" >&2; exit 1; }
}

cert root root "$P256" "$CA" "$SIGN"
cert mid root "$P256" "$CA" "$SIGN"
cert low mid "$P256" "$CA" "$SIGN"
cert leaf low "$P256" "$HOST,IP:192.0.2.1,IP:2001:db8::1" "extendedKeyUsage=serverAuth" "keyUsage=digitalSignature"
cert other other "$P256" "$CA" "$SIGN"

# algorithms: the root and the leaf have the same kind of key
cert rootRsa rootRsa rsa:2048 "$CA" "$SIGN"
cert leafRsa rootRsa rsa:2048 "$HOST"
cp leafRsa.csr leafPss.csr; cp leafRsa.key leafPss.key
OPTIONS="-md sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -sigopt rsa_mgf1_md:sha384" cert leafPss rootRsa "" "$HOST"
cp leafRsa.csr leafSha1.csr; cp leafRsa.key leafSha1.key
OPTIONS="-md sha1" cert leafSha1 rootRsa "" "$HOST"
cert root384 root384 "ec -pkeyopt ec_paramgen_curve:P-384" "$CA"
OPTIONS="-md sha384" cert leaf384 root384 "ec -pkeyopt ec_paramgen_curve:P-384" "$HOST"
cert root521 root521 "ec -pkeyopt ec_paramgen_curve:P-521" "$CA"
OPTIONS="-md sha512" cert leaf521 root521 "ec -pkeyopt ec_paramgen_curve:P-521" "$HOST"
cert rootEd rootEd ed25519 "$CA"
cert leafEd rootEd ed25519 "$HOST"
cert rootWeak rootWeak rsa:1024 "$CA"
cert leafWeak rootWeak "$P256" "$HOST"

# limits of a CA
cert flat root "$P256" "$CA,pathlen:0" "$SIGN"
cert underFlat flat "$P256" "$CA" "$SIGN"
cert leafFlat flat "$P256" "$HOST"
cert leafUnderFlat underFlat "$P256" "$HOST"
cert notCa root "$P256" "basicConstraints=CA:FALSE"
cert leafNotCa notCa "$P256" "$HOST"
cert noSign root "$P256" "$CA" "keyUsage=critical,cRLSign"
cert leafNoSign noSign "$P256" "$HOST"
cert mailCa root "$P256" "$CA" "$SIGN" "extendedKeyUsage=emailProtection"
cert leafMailCa mailCa "$P256" "$HOST"
UNTIL=20250601000000Z cert oldCa root "$P256" "$CA" "$SIGN"
cert leafOldCa oldCa "$P256" "$HOST"

# limits of a leaf
cert client root "$P256" "$HOST" "extendedKeyUsage=clientAuth"
cert anyUse root "$P256" "$HOST" "extendedKeyUsage=anyExtendedKeyUsage"
cert agree root "$P256" "$HOST" "keyUsage=critical,keyAgreement"
UNTIL=20250601000000Z cert expired root "$P256" "$HOST"
FROM=20400101000000Z cert future root "$P256" "$HOST"
cert critical root "$P256" "$HOST" "1.2.3.4=critical,ASN1:UTF8String:x"
cert unknown root "$P256" "$HOST" "1.2.3.4=ASN1:UTF8String:x"
cert wild root "$P256" "subjectAltName=DNS:*.example.com"
cert own own "$P256" "$HOST"

# name constraints: limited may issue below example.com but not secret.example.com, and for 192.0.2.0/24
cat >limited.names <<'N'
nameConstraints=critical,@limits
[limits]
permitted;DNS.0=example.com
permitted;IP.0=192.0.2.0/255.255.255.0
excluded;DNS.0=secret.example.com
N
cert limited root "$P256" "$CA" "$SIGN" "$(cat limited.names)"
cert inside limited "$P256" "$HOST,DNS:example.com,IP:192.0.2.9"
cert outside limited "$P256" "$HOST,DNS:www.example.org"
cert lookalike limited "$P256" "subjectAltName=DNS:www.badexample.com"
cert secret limited "$P256" "subjectAltName=DNS:a.secret.example.com"
cert wideWild limited "$P256" "subjectAltName=DNS:*.example.com"
cert outsideIp limited "$P256" "$HOST,IP:192.0.3.1"
cert outsideIp6 limited "$P256" "$HOST,IP:2001:db8::1"
cert belowLimited limited "$P256" "$CA" "$SIGN"
cert deepOutside belowLimited "$P256" "subjectAltName=DNS:www.example.org"
printf '%s\n' 'nameConstraints=critical,permitted;dirName:dir' '[dir]' 'O=Good' >dir.names
cert dirCa root "$P256" "$CA" "$SIGN" "$(cat dir.names)"
SUBJECT="/O=Good/CN=a" cert dirGood dirCa "$P256" "$HOST"
SUBJECT="/O=Bad/CN=a" cert dirBad dirCa "$P256" "$HOST"

# mid under a second root as well, and two CAs that signed each other
cp mid.csr midCross.csr; cp mid.key midCross.key
cert midCross other "" "$CA" "$SIGN"
cert loopA loopA "$P256" "$CA"
cert loopB loopA "$P256" "$CA"
cp loopA.csr loopA2.csr; cp loopA.key loopA2.key
cert loopA2 loopB "" "$CA"
cert leafLoop loopB "$P256" "$HOST"

{
  echo '// Made by make.sh: the certificates of path.test.xl.'
  for f in *.crt; do printf 'export const %s: str = "%s"\n' "${f%.crt}" "$(awk '{printf "%s\\n", $0}' "$f")"; done
} >"$out"
grep -c 'export const' "$out"

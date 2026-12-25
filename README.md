# xl-xls

TLS for [xlang](https://github.com/hasirciogluhq/xlang), written in xlang: a client and a server for TLS 1.3 and TLS 1.2, and the
validation of certificates. No external library is linked.

- **In a program:** on a TCP socket or on any stream you bring, on Linux, macOS and Windows.
- **In a kernel:** the same code without an OS. The kernel supplies pages, entropy, a clock and the trusted roots.

## Install

```bash
xl pkg install github.com/hasirciogluhq/xl-xls
```

It needs the stdlib 1.10.0 or newer.

## Client

```xlang
from "std" import println, fromC
from "github.com/hasirciogluhq/xl-xls" import TlsConn, TLS_OK, tlsConnectHost, tlsWrite, tlsRead, tlsClose, tlsErrorText

@entry fn main() -> i32 {
    local c: TlsConn = TlsConn { }
    local r = tlsConnectHost(&c, "example.com", 443)
    if r != TLS_OK {
        println("{}", fromC(tlsErrorText(r)))
        return 1
    }
    defer tlsClose(&c)
    local request = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
    tlsWrite(&c, request.ptr, request.len)
    local buf: [u8; 4096] = [0; 4096]
    local n = tlsRead(&c, &buf[0], 4096)
    println("{} bytes", n)
    return 0
}
```

The certificate chain is checked against the root certificates of the OS, and the name or address against the certificate.
Nothing turns that off. `trustSetBundlePem` replaces the roots, for a private certificate authority.

## Server

```xlang
local credentials: TlsCredentials = TlsCredentials { }
tlsLoadCredentials(&credentials, "server.crt", "server.key")      // PEM files; check the result
local listener = tlsListen(0, 8443)
local c: TlsConn = TlsConn { }
if tlsAccept(listener, &credentials, &c) == TLS_OK {
    tlsWrite(&c, "hello", 5)
    tlsClose(&c)
}
```

## Choices

`TlsClientConfig` and `TlsServerConfig` say what a connection should be. The functions whose name ends in `With` take one.

```xlang
local own = TlsClientConfig()
own.protocols.push(String("h2"))                    // ALPN; `tlsProtocol(&c)` is what the server chose
own.roots = &roots                                  // a RootStore; nil: the roots of the process
own.credentials = &certificate                      // shown to a server that asks for a certificate
tlsConnectHostWith(&c, "example.com", 443, &own)

local config = TlsServerConfig()
config.credentials.push(&first)                     // the first one that names the server the client asked for (SNI) is used
config.credentials.push(&second)
config.clientRoots = &staff                         // clients need a certificate of these CAs (`clientRequired`)
tlsAcceptWith(listener, &config, &c)                // then `tlsPeerCertificate(&c)`, `tlsServerName(&c)`
```

A handshake that fails tells the other side why, with the alert of RFC 8446 section 6.2.

## Resumption

The next connection to the same server can skip the certificates and signatures (TLS 1.3). Both sides turn it on:

```xlang
local session = TlsSession()                        // one for each server, kept between the connections
own.session = &session                              // `c.resumed` says whether it worked

local keys = TlsTicketKeys()                        // one for the server; `keys.rotate()` once a day or less often
config.tickets = &keys
```

- The key exchange runs all the same, and there is no early data, which could be replayed.
- Both sides check the certificate of the other again: dates, roots, host name, revocation.
- A ticket is used once, and is good for a day after the full handshake. The next one arrives with the first `tlsRead`.

## Revocation

```xlang
local revoked = RevocationList()
revoked.addPem(crl)                                 // CRLs; `add` takes DER
own.revocation = &revoked                           // also in TlsServerConfig, for the certificates of clients
revoked.required = true                             // refuse a certificate whose state is unknown; without it only a revoked one

tlsSetStaple(&credentials, response, length)        // a server: the OCSP response it sends along
```

A client with a `revocation` asks the server for an OCSP response and checks it. The package downloads nothing: getting CRLs and responses,
and renewing them, is up to the program. Without `revocation` a revoked certificate is accepted until it expires.

## Any stream

`tlsClientOver` and `tlsServerOver` run on a `TlsTransport`, an interface with `read` and `write`: a connection that starts in plain
text (STARTTLS, PostgreSQL), the stream of a fiber runtime, memory. `tlsClose` leaves the stream open.

## In a kernel

Give the stdlib what an OS would, set the roots, and use `tlsClientOver` and `tlsServerOver`:

```xlang
bareSetPages(map, unmap)          // from "std/sys"
bareSetEntropy(seed)              // without it every handshake fails; nothing is made up
bareSetClock(now)                 // certificates have dates
trustSetBundlePem(roots, length)
```

[test/e2e/bare/x86_64.xl](test/e2e/bare/x86_64.xl) is a whole x86-64 kernel in which a client and a server talk to each other.

## What is supported

| | |
| --- | --- |
| Versions | TLS 1.3 (RFC 8446), TLS 1.2 (RFC 5246); a downgrade is detected |
| Suites, TLS 1.3 | `CHACHA20_POLY1305_SHA256`, `AES_128_GCM_SHA256`, `AES_256_GCM_SHA384` |
| Suites, TLS 1.2 | the same ciphers with `ECDHE_ECDSA` and `ECDHE_RSA`; extended master secret |
| Key exchange | X25519MLKEM768 (TLS 1.3), against recordings opened by a later quantum computer; X25519, P-256, P-384; HelloRetryRequest in both roles |
| Certificates | ECDSA P-256, P-384 and P-521, Ed25519, RSA of 2048 to 4096 bits; `TlsCredentials` takes ECDSA P-256 and P-384 and RSA |
| Choices | ALPN (RFC 7301), a certificate by server name (SNI), certificates of clients in both roles |
| Resumption | TLS 1.3 tickets (RFC 8446 section 4.6.1) in both roles, always with a key exchange |
| Revocation | CRLs (RFC 5280 section 5) and stapled OCSP responses (RFC 6960, RFC 6066 section 8), when the program asks for it; `status_request` in a certificate (RFC 7633) |
| Validation | RFC 5280: a path to a root is found whatever the order of the certificates sent; dates, `basicConstraints`, `keyUsage`, `extendedKeyUsage`, name constraints; a critical extension that is not known is refused, SHA-1 and MD5 too |

Not yet: Ed25519 keys of our own, resumption of TLS 1.2, delta CRLs.

**Timing:** ML-KEM, X25519, ChaCha20-Poly1305 and the comparison of MACs take the same time whatever the secret. The private-key
operations of RSA and ECDSA (and with them the P-256 and P-384 key exchange) and the table-based AES of `std/crypto` do **not** yet. Where an
attacker can measure a server very precisely, on the same machine above all, do not rely on them until that is fixed.

Never: SSL 3, TLS 1.0 and 1.1, RSA key transport, CBC suites, RC4, renegotiation, compression.

## Layout

| File | Content |
| --- | --- |
| `src/index.xl`, `src/tls.xl` | the public names |
| `src/socket.xl` | client and server on TCP sockets |
| `src/client.xl`, `client13.xl`, `client12.xl` | the client: ClientHello and ServerHello, then each version |
| `src/server.xl`, `server13.xl`, `server12.xl` | the server, the same way |
| `src/config.xl` | what a client and a server want |
| `src/session.xl` | sessions of a client, tickets of a server |
| `src/handshake.xl` | handshake messages, key exchange, ALPN |
| `src/auth.xl` | certificate messages and the proof of the key, for both sides |
| `src/record.xl` | records, `tlsRead`, `tlsWrite`, `tlsClose` |
| `src/keys.xl`, `src/sign.xl` | transcripts and key derivation; signature schemes |
| `src/conn.xl`, `src/wire.xl`, `src/names.xl` | connection state, result codes and suites; bytes; IANA names |
| `src/credentials.xl`, `src/truststore.xl` | a certificate with its key; the roots of the process |
| `src/x509/der.xl`, `cert.xl` | DER; one certificate: its fields, names and signature |
| `src/x509/path.xl`, `roots.xl` | validation of a chain; a set of trusted roots |
| `src/x509/revocation.xl` | CRLs and OCSP responses |

## Test

```bash
test/run.sh "$(command -v xlc)" <stdlib dir>
test/bogo/run.sh "$(command -v xlc)" <stdlib dir>       # needs git and go
```

The second one runs [BoGo](https://github.com/google/boringssl/blob/main/ssl/test/PORTING.md), the protocol tests of BoringSSL: a peer
that breaks the rules on purpose. [test/bogo/config.json](test/bogo/config.json) lists the tests that do not pass, with the reason.

## License

Apache-2.0

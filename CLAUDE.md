# xl-xls

TLS 1.2 and 1.3 and X.509 validation for xlang, in user space and in a kernel. The scope is that of rustls.

## Rules

- Repo content is English. User chat is Turkish.
- Never add `Co-Authored-By` trailers or any AI attribution to commits, pull requests or files.
- Conventional Commits. release-please makes the releases; never edit `CHANGELOG.md` or
  `.release-please-manifest.json`, or push a version tag, by hand.
- **No external library**, dynamic or static. Everything is xlang. Other TLS implementations appear only in the tests, as the
  peer; nothing in the API or in a name refers to one.
- **No OS call in the core.** Pages, entropy and the clock come from `std/sys`, which a program without an OS fills in
  (`std/sys/bare`); records go through a `TlsTransport`. What needs sockets or files is behind `#if os != "none"`.
- Validation is never weakened to make a connection work, and there is no switch that turns it off. Without entropy or a
  clock a handshake fails.
- SSL 3, TLS 1.0 and 1.1, RSA key transport, CBC suites, RC4 and export ciphers stay out.
- Bytes from the peer are untrusted: check every length against its message. Code that touches secrets does not branch on them or
  index with them; compare MACs with `ctEq`.
- Cryptographic primitives belong to `std/crypto`; a missing one is added there with the published test vectors.
- std carries a copy of `src/` for its HTTPS client: a change here reaches std through its script, never by hand.
- Cite the RFC section for every rule of the protocol. The tables of the README match `src/` in the same change.

## Test

`test/run.sh <xlc> <stdlib dir>` (absolute paths) is what CI runs. Windows from Linux: build with
`--target x86_64-pc-windows-msvc`, run with Wine.

`test/bogo/run.sh <xlc> <stdlib dir>` runs the protocol tests of BoringSSL, in CI too. `test/bogo/config.json` holds the known failures;
a fix takes its line out, and a new line needs a reason (the kinds are in the header of the script).

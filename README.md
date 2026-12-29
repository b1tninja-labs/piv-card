# piv-card

Repository: <https://github.com/b1tninja-labs/piv-card> (public since 2026-11-14). Not published to crates.io
(`publish = false`).

A read-only Rust library and command-line tool that looks inside a smart card carrying the PIV application
(NIST SP 800-73-5) through PC/SC. It tells you which certificate slots hold a certificate, what key each certificate
carries (`RSA 2048`, `EC P-256`, ...), what the Key History object says and, if you ask, how many PIN tries are left.
It does this without a PIN, and it never changes anything on the card.

## What it does, and what it does not

It does:

- list PC/SC readers, connect to a card, and send APDUs, reassembling responses longer than 256 bytes with GET RESPONSE;
- SELECT the PIV application and GET DATA for the four certificate objects (slots 9A, 9C, 9D, 9E) and the Key History
  object;
- decode a certificate object, including the gzip-compressed form (`CertInfo` `01`), and name the public key in it,
  flagging a key whose algorithm parameters break the rules of RFC 8017 or RFC 5480;
- explain a status word for the command that returned it, and say when the standard does not list that word for
  that command instead of inventing a meaning;
- with `--pin-status`, send VERIFY with no data to read the PIN retry counter.

It does **not**, and will not without a separate design decision (see [ROADMAP.md](ROADMAP.md), "Not built, and
why"):

- authenticate: no PIN is ever presented, and the 9B administration key is never used;
- generate a key, write or replace a data object, change or reset a PIN;
- sign, decrypt or use a private key in any way, so it reports private keys as "not tested";
- verify a certificate (signature, validity, chain, revocation);
- bridge to GnuPG. That is a goal, and the certificate decoding is groundwork for it, but no bridge exists.

An empty slot is not proof that no key is there: SP 800-73-5 Part 2 has no command that reads a public key back, so a
key without a certificate looks the same as no key. The report says so rather than guessing.

## The `piv-inventory` tool

    cargo run --bin piv-inventory                       # every reader that has a PIV card
    cargo run --bin piv-inventory -- --reader NAME      # readers whose name contains NAME
    cargo run --bin piv-inventory -- --pin-status       # also read the PIN retry counter

It runs on Windows and Linux, needs the PC/SC service (built in on Windows, `pcscd` on Linux) and a reader with a card in it. An
illustration of the output, with made-up values (this is hand-written from the code, not a capture from a card):

    == Example USB Smart Card Reader 0
    9A X.509 Certificate for PIV Authentication          object empty; cannot tell whether a key pair exists (a key without a certificate cannot be seen)
    9C X.509 Certificate for Digital Signature           no such object; cannot tell whether a key pair exists
    9D X.509 Certificate for Key Management              certificate present (801 bytes); public key visible: RSA 2048
    9E X.509 Certificate for Card Authentication         certificate present (1176 bytes); public key visible: EC P-256
    private keys: not tested (needs the PIN and a key operation)
    Key History: object empty (records no retired keys)
    PIN: RetriesLeft(3)

A reader with no PIV application (the Microsoft Virtual Smart Card on Windows is one) is reported and skipped.
`docs/inventory.md` explains each line and the limits of what a PIN-less read can show.

## As a library

The crate is not yet on crates.io (see "Dependencies"). The modules:

- `apdu`: command and response framing and `exchange_to_vec` (types re-exported from `apdu-core` and `apdu-exchange`);
- `piv`: the PIV AID, SELECT, GET DATA, and `parse_certificate_object`;
- `reader`: PC/SC listing, connecting, and a `Transmit` implementation over a `pcsckit` card;
- `inventory`: the read-only report and the PIN-status probe;
- `explain`: status words in plain language;
- `public_key`: the algorithm and size of the key in a DER certificate.

`docs/layout.md` says where new modules go.

## Dependencies, and why you need other repositories

`piv-card` builds on crates that are developed in sibling repositories and are not on crates.io yet, so they are path
dependencies. To build it, check these repositories out side by side:

    parent/
      piv-card/     this repository
      cardkit/      https://github.com/b1tninja-labs/cardkit   apdu-core, apdu-exchange, piv-model
      berkit/       https://github.com/b1tninja-labs/berkit    a DER reader, used by public_key
      pcsckit/      https://github.com/b1tninja-labs/pcsckit   the system PC/SC service, through apdu-exchange
      qcowkit/      https://github.com/b1tninja-labs/qcowkit   the DEFLATE decoder for compressed certificates

There are no third-party dependencies.

    git clone https://github.com/b1tninja-labs/piv-card
    git clone https://github.com/b1tninja-labs/cardkit
    git clone https://github.com/b1tninja-labs/berkit
    cd piv-card && cargo test

`crates/piv-card/Cargo.toml` names them as `../../../cardkit/crates/...` and `../../../berkit/crates/berkit`, which
is `parent/cardkit` and `parent/berkit` from `parent/piv-card/crates/piv-card`. The CI workflow checks out the same
layout; it passed once on `main` (run 43544521875, 2026-11-14). The crate stays `publish = false` until those crates are published. `docs/cardkit-migration.md` records what
moved into `cardkit` and why.

## Status

Early, and honest about it.

- It is verified against **scripted traffic**: the tests drive the code with a mock card that must see the exact
  bytes the code sends. Every byte string is constructed from the standard or invented, and the tests say so.
- It has been run against **one real card, through one reader, on one Windows PC**, once. Nothing else is claimed:
  no other card, reader, driver or operating system has been tried, and no trace of that run is kept.
- The test that talks to a real reader is `#[ignore]`d and is not run in CI.

[ROADMAP.md](ROADMAP.md) lists every obligation with the standard clause it comes from and the test that covers
it. A row is marked `[ok]` only when the test was seen to fail with the code deliberately broken; what is missing from
the others is written next to them. [docs/matrix.md](docs/matrix.md) is generated from the source, the tests and the
roadmap by `python tools/matrix.py`.

## Standards

Facts about the PIV card application, the status words, the BER-TLV encoding and the certificate and key formats come
from the standards, read in the primary text, not recalled: NIST SP 800-73-5 Parts 1 and 2, RFC 5280, RFC 5480 and
RFC 8017. A clause is cited by section next to the code that depends on it, and a claim with no source is marked as
having none. ISO/IEC 7816-4 and the PC/SC specifications were not read for this repository; the behaviour that rests
on them is marked in the roadmap.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps
    python tools/matrix.py --check

Hardware test, with a reader and card attached (needs the PC/SC service):

    cargo test -- --ignored

On Linux, `pcsckit` links `libpcsclite`: install `libpcsclite-dev`. macOS is not supported. Minimum supported Rust version:
1.85 (see `docs/msrv.md`). See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).

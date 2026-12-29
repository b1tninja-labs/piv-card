# Migration onto the cardkit crates

> Historical. Since 2026-12-29 `piv-card` reaches readers through `pcsckit` and inflates with `qcowkit`; the `pcsc` and
> `flate2` crates named below are gone.

`piv-card` now builds on `apdu-core`, `apdu-exchange` and `piv-model` from the `cardkit` repository. The three
crates are not published to crates.io, so `crates/piv-card/Cargo.toml` names them as path dependencies
(`path = "../../../cardkit/crates/<name>"`); a checkout of `piv-card` builds only beside a checkout of
`cardkit`. `pcsc` and `flate2` stay. `Cargo.lock` gained the three packages and nothing else.

Nothing in this change used a real card or reader. Every byte string in the new tests is `constructed`, or
says which section of SP 800-73-5 Part 2 shows that command.

## What moved, and why

| Was in piv-card | Now | Why |
|---|---|---|
| `apdu::Command`, `Command::new`, `encode` (short form only, owned data) | `apdu_core::Command` (borrowed data, `encode_into(Form, &mut [u8])`), re-exported as `piv_card::apdu::Command` | one framing implementation, with the short and extended forms and the ISO length-decoding rule |
| `apdu::Response`, `Response::parse`, `status`, `is_success` | `apdu_core::Response` and `StatusWord`, re-exported | same |
| `apdu::ApduError` | `apdu_core::Error`, re-exported under the old name | same |
| a single `SCardTransmit` per command, 258-byte buffer, no GET RESPONSE | `apdu_exchange::exchange` over a `Transmit` implementation | an object over 256 bytes could not be read at all; a certificate is about 1,856 bytes |
| `piv::PIV_AID` | `piv_model::PIV_AID`, re-exported as `piv::PIV_AID` | the constant now carries its anchor (Part 1 §2.2) |
| `piv::OBJ_*` as `[u8; 3]` | `piv_model::DataObject` values with the same constant names | the tag, container ID and slot of each object come from one table |
| `CertInfo` read as `first() == Some(&1)` | `piv_model::CertInfo::from_value` | the legal values are `00` and `01` only |
| SELECT and GET DATA header bytes | `piv_model::header` constants | same source |

Kept in `piv-card`: the BER-TLV walk (`piv-model` has no TLV codec), gzip inflation with `flate2`, and the
PC/SC calls.

## Dependencies

No new third-party dependency. The three path dependencies are the point of the change; the reason for each
is in the comment in `Cargo.toml`.

## API changes

`piv-card` is unpublished at 0.1.0. Names kept wherever the type allowed.

| Item | Change |
|---|---|
| `apdu::Command` | now `apdu_core::Command<'a>`. `Command::new(cla, ins, p1, p2, data, le)` with a checked `Result` is gone: it is `Command::new(cla, ins, p1, p2).with_data(data).with_le(n)`, and a too-long data field is an error at `encode_into`, not at construction. `Le` is a byte count (`256` for wire `00`), not the wire byte. `encode()` is `encode_into(Form::Short, &mut buf)` |
| `apdu::Response` | now `apdu_core::Response<'a>`: `data: &[u8]`, `status: StatusWord`. The `sw1`, `sw2`, `status()` and `is_success()` members became `status.sw1()`, `status.sw2()`, `u16::from(status)` and `status.is_success()` |
| `apdu::ApduError` | same name, now `apdu_core::Error`; its variants differ (`DataTooLong { len, max }`, `ResponseTooShort`, and others) |
| `apdu` additions | `Form`, `StatusWord`, `Transmit` (re-exports); `Reply { data: Vec<u8>, status }` with `is_success()`, the owned form of a response; `exchange_to_vec(&mut impl Transmit, &Command) -> Result<Reply, apdu_exchange::Error<_>>`; `MAX_RESPONSE_DATA` (65,536) |
| `piv::select_piv()` | returns `Command<'static>`; same bytes |
| `piv::get_data(&[u8; 3])` | now `get_data(DataObject) -> GetData`, and `GetData::command()` gives the `Command` (the tag list must live somewhere). It also handles the one- and two-byte tags `7E` and `7F61` |
| `piv::OBJ_PIV_AUTH`, `OBJ_SIGNATURE`, `OBJ_KEY_MANAGEMENT`, `OBJ_CARD_AUTH` | type `[u8; 3]` became `DataObject`; same names |
| `piv::PIV_AID` | same type, now a re-export |
| `piv::PivError` | new variants `CertInfo(CertInfoError)` and `MissingCertificate`; `Tlv` and `Decompress` unchanged. `PivError` now implements `source()` for `Decompress` |
| `piv` additions | `select(&mut impl Transmit)`, `read_object(&mut impl Transmit, DataObject)` and `CommandError<E>` (`Exchange(apdu_exchange::Error<E>)` or `Status(StatusWord)`) |
| `reader::Session::transmit(&self, &Command) -> Result<Reply, Error>` | same name and `&self`; now returns the owned `Reply` (a field `status`, not a method) and runs the exchange, so a long response is reassembled |
| `reader::Error` | new variant `Exchange(apdu_exchange::Error<pcsc::Error>)` for the bounds and size limits; a transport failure still maps to `Pcsc`, a framing failure to `Apdu`. `source()` added |
| `reader` additions | `PcscTransport` (the `Transmit` implementation), `Session::transport()`, `PCSC_CAPABILITIES` |

`tests/reader_hardware.rs` changed only in its failure message (`resp.status` for `resp.status()`), so it still
compiles. It was not run.

## The transport

`PcscTransport` wraps `&pcsc::Card` and does one `SCardTransmit` per call. Its `Capabilities` are
`PCSC_CAPABILITIES`:

* `max_command` and `max_response` are 264, `pcsc::MAX_BUFFER_SIZE`. Source: `pcsc` 2.9.0 `src/lib.rs`,
  "Maximum amount of bytes in a short APDU command or response", which is `ffi::MAX_BUFFER_SIZE` = 264 in
  `pcsc-sys` 1.3.0 `src/lib.rs`. A short command is at most 261 bytes and a short response at most 258, so
  the limit is never the binding one.
* `extended` is `false`. `pcsc` has `MAX_BUFFER_SIZE_EXTENDED`, but nothing here says a reader or card takes
  extended APDUs, and GET RESPONSE needs only short ones.
* `reader_resolves` is `false`, the `apdu-exchange` default: the host follows `61xx` and resends after
  `6Cxx`. This is an ASSUMPTION. PC/SC does not expose the reader's exchange level (CCID 1.1 §5.1
  `dwFeatures`), and the PC/SC specification is not in the corpus. If a reader already resolved `61xx` the
  host sees `9000` and sends nothing more; if a reader hid a `61xx` and the host then sent GET RESPONSE, the
  card would answer an error. Not observed, because no card was tried.

The default `Policy` is used: chaining when needed (never reached by SELECT or GET DATA), one resend after
`6Cxx`, at most 256 GET RESPONSE commands, GET RESPONSE class following the command (`00` here). `6Cxx` makes
the command go out twice; for the two reads this crate sends that is harmless, and `exchange_to_vec` says
not to use it for a command with side effects.

## Behaviour changes

| Change | Test |
|---|---|
| An object longer than 256 bytes is read: `61xx` is followed with GET RESPONSE, `61 00` meaning 256 | `tests/cardkit_exchange.rs::get_data_reads_a_1856_byte_object_delivered_in_61xx_pieces` (1 command + 7 GET RESPONSE, last with Le `40`); `a_gzip_compressed_certificate_longer_than_one_response_is_read_and_inflated`; `a_corrupt_gzip_stream_is_reported_after_a_multi_piece_read` |
| A first piece followed by a refusal is an error, not a short object | `a_failure_after_the_first_piece_is_a_status_error_not_a_short_object` |
| `6Cxx` is resent once with the corrected Le | `a_wrong_le_is_corrected_once_and_the_data_returned` |
| `CertInfo` other than `00` and `01` is `PivError::CertInfo`, not "uncompressed" (the old test was `first() == Some(&1)`, so `03` read as uncompressed and `FF` as uncompressed too) | `tests/piv_objects.rs::only_cert_info_00_and_01_are_accepted` (all 256 values), `cert_info_of_the_wrong_length_is_an_error`; `cardkit_exchange.rs::a_cert_info_with_reserved_bits_is_rejected_not_read_as_uncompressed` |
| A non-empty object with no tag `70`, other than `53 00`, is `PivError::MissingCertificate`, not `Ok(None)` | `piv_objects.rs::a_non_empty_object_without_tag_70_is_an_error`, `only_the_zero_length_object_is_empty`; `cardkit_exchange.rs::an_object_with_no_certificate_that_is_not_53_00_is_an_error` |
| `53 00` is recognised by byte equality with `piv_model::EMPTY_DATA_OBJECT`, so `53 81 00` (the same empty value with a long-form length) is now `MissingCertificate` | `piv_objects.rs::only_the_zero_length_object_is_empty` |
| A top-level tag other than `53` is a `Tlv` error (already the case; now tested) | `piv_objects.rs::wrapper_other_than_53_is_a_tlv_error` |
| A status other than `9000` from SELECT or GET DATA is `CommandError::Status`, not data | `select_reports_a_status_other_than_9000`, `a_missing_object_is_a_status_error` |

The change from `Ok(None)` to an error for an object with no tag `70` is a conservative choice. Neither
reading has a source: SP 800-73-5 does not say what a certificate object without tag `70` means, and the
earlier `Ok(None)` had no source either. An error makes the caller look; it is easy to relax if a card is
found that returns such an object. The same holds for `53 81 00`.

Unchanged and unsourced: empty input (no bytes) is `Ok(None)`, kept because the old test asserts it, and an
object with no tag `71` is read as uncompressed although Part 1 lists `CertInfo` as a fixed one-byte element.

## Corrected anchors

The migration corrected four anchors that the first version of this crate had wrong or loose. `ROADMAP.md` carries
the corrected rows; the corrections are:

- The AID is anchored to SP 800-73-5 Part 1 §2.2. Part 2 §3.1.1 gives the SELECT syntax and only refers to Part 1
  for the AID.
- The zero-length object `53 00` is stated by the standard only for objects created but not used before issuance
  (Part 1 §4.1.1). Reading it as "an unpopulated slot" after issuance is this crate's interpretation.
- `CertInfo` takes the values `00` and `01` only (Part 1 Appendix A, after Table 40); the first version tested
  only for `01`, so any other value read as uncompressed.
- Reading an object longer than 256 bytes follows `61xx` with GET RESPONSE (Part 2 Appendix A.4.1 Command 3 and
  Appendix A.6 Table 25). GET RESPONSE itself is ISO/IEC 7816-4, which is not in the corpus the author used.

The PC/SC transport is `reader::PcscTransport`; its 264-byte buffer limit comes from `pcsc` 2.9.0
`MAX_BUFFER_SIZE`, and that the host resolves `61xx` and `6Cxx` is an assumption (see "The transport" above).

## Not verified

* No real card or reader was used. The hardware test was neither run nor needed to compile; it compiles.
* ISO/IEC 7816-4 and PC/SC are not in the corpus. `61xx`/GET RESPONSE and `6Cxx` behaviour, and whether a
  Windows PC/SC driver already resolves them, rest on `apdu-exchange`'s own documented, unread rules.
* The PC/SC buffer limit of 264 is the `pcsc` crate's constant; whether it comes from the PC/SC specification
  was not checked.
* The MSRV (1.85) is declared and was not built: the gates ran on the installed stable toolchain (cargo 1.99.0).
  `cargo` resolved the lock file with the 1.85 rust-version, which is a lock-file property, not a build check.
* The cardkit crates have their own unverified items (see their `ROADMAP.md` and `README.md`); the PC/SC
  transport has no test against a real `pcsc::Card`, only against the scripted `Transmit`.
* The 1,856-byte figure is "recommended 1856 bytes, may be larger" from `cardkit/docs/design/piv-model.md`; the
  tests use it as a size, not as a limit.

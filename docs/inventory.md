# Read-only inventory

`piv-inventory` (`cargo run --bin piv-inventory [-- --reader NAME] [--pin-status]`) prints, for each reader with a PIV
card, which certificate slots (9A, 9C, 9D, 9E) hold a certificate, the Key History object, and with `--pin-status` the
PIN retry counter. The library is `piv_card::inventory` and `piv_card::explain`.

It sends SELECT and GET DATA only. `--pin-status` adds VERIFY with no data and no PIN. SP 800-73-5 Part 2 §3.2.1
says that command "CAN be used to retrieve the number of further retries allowed ('63 CX') or to check whether
verification is not needed ('90 00')"; it does not say in so many words that no try is consumed, so that part is an
inference, and no card's behaviour is claimed beyond the one run below. It never authenticates with the 9B administration key, never
generates a key and never writes.

## What it can and cannot tell

- A certificate in a slot shows the public key. An empty object (`53 00`) or a missing one shows nothing about a
  key pair: Part 2 has no command that reads a public key back (only GENERATE ASYMMETRIC KEY PAIR returns one, at
  generation), so "empty" and "key without certificate" look the same, and the output says so.
- "Public key visible" and "private key usable after the PIN" are separate facts. Only the first is reported; the
  second needs the PIN and a key operation and is printed as "not tested".

## One real run

The tool has been run once against real hardware: one Windows PC, a USB smart-card reader that the PC/SC service
listed by its driver name, and one PIV card. The card had no certificate in 9A or 9C (empty objects), a 799-byte
certificate in 9D, a 1174-byte certificate in 9E, a Key History object of `53 00` (records no retired keys), and
PIN retries `63 CA` (10). The Microsoft Virtual Smart Card reader, which the same PC lists as a second reader,
answered SELECT with `6A82` and was reported as having no PIV application. The Key History `53 00` case was found
this way and is now a test; before, the crate called it malformed. That is the only real-card evidence this crate
has: no other card, reader, driver or operating system has been tried.

## Status words for the administration key

SP 800-73-5 Part 2 §3.2.4 lists for GENERAL AUTHENTICATE only `61xx`, `6982`, `6A80`, `6A86` and `9000`
(`cardkit/docs/design/piv-model.md`, from Part 2 lines 1275-1286). `63 CX` (retries) and `69 83` (blocked) belong to
VERIFY, CHANGE REFERENCE DATA and RESET RETRY COUNTER. So the standard defines no retry counter or blocked status
for authenticating with 9B: whether a card has one is the card's own behaviour, and `explain` flags such a word as
"not listed for this command". The `-1201` and `-1205` numbers from `piv-tool` are `OpenSC` error codes, not
status words, and are not in any source here.

## Key findings

`public_key::key_algorithm` reports a `SubjectPublicKeyInfo` it can name, and also flags one that breaks the
parameter rules of the RFC that defines the algorithm. The finding is `KeyAlgorithm::NonConformingParameters`,
distinct from `Unrecognised` (an OID this module does not know) and `Unreadable` (DER that does not parse):

- `rsaEncryption` whose parameters are absent or are not NULL. RFC 8017 Appendix A.1 and A.2.2: the parameters
  "SHALL have a value of type NULL" (the ASN.1 comment there says they MUST be present and MUST be NULL).
- `id-ecPublicKey` whose parameters are absent or are not a `namedCurve` OBJECT IDENTIFIER, including the
  `implicitCurve` (NULL) and `specifiedCurve` (SEQUENCE) arms. RFC 5480 §2.1.1: the parameter "MUST always be
  present", and `implicitCurve` and `specifiedCurve` "MUST NOT be used in PKIX". An unknown but well-formed
  `namedCurve` stays `Unrecognised`.
- Either with a further field after the parameters: the `AlgorithmIdentifier` then has more fields than the
  one parameter the RFC allows.

The walk down the certificate was checked against RFC 5280 §4.1: `Certificate` is `tbsCertificate`,
`signatureAlgorithm`, `signatureValue`; `TBSCertificate` is `[0] EXPLICIT version DEFAULT v1`, `serialNumber`,
`signature`, `issuer`, `validity`, `subject`, `subjectPublicKeyInfo`, then `issuerUniqueID [1]`,
`subjectUniqueID [2]` and `extensions [3]`. The reader skips an optional leading `[0]` and takes the sixth
remaining field, so it did the right thing already; a test now builds a certificate with all three trailing
optional fields so that this is checked and not assumed (§4.1.2.8: unique identifiers appear only in v2 or v3,
extensions only in v3; the reader does not enforce those version rules and says nothing about them).

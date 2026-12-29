//! The public-key algorithm and size read from a certificate's `SubjectPublicKeyInfo`.
//!
//! Every certificate here is CONSTRUCTED by hand from the ASN.1 of RFC 5280 §4.1 (`Certificate`,
//! `TBSCertificate`, `SubjectPublicKeyInfo`), RFC 8017 Appendix A.1.1 (`RSAPublicKey`) and RFC 5480 §2.1.1
//! (`id-ecPublicKey` with a `namedCurve`). The fields the reader does not look at (names, validity, signature)
//! are filler: they are well-formed DER but sign nothing and no key in them is real. No card was used.

mod common;

use common::{Mock, Reply, certificate_object, h, pieces_script, tlv};
use piv_card::inventory::{ObjectState, inventory};
use piv_card::public_key::{
    Curve, KeyAlgorithm, OID_EC_PUBLIC_KEY, OID_RSA_ENCRYPTION, OID_SECP256R1, OID_SECP384R1,
    key_algorithm,
};

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OID: u8 = 0x06;
const BIT_STRING: u8 = 0x03;

/// `AlgorithmIdentifier` for RSA: the OID and a NULL parameter (RFC 8017 Appendix A.1: MUST be NULL).
fn rsa_algorithm() -> Vec<u8> {
    let mut body = tlv(OID, &OID_RSA_ENCRYPTION);
    body.extend([0x05, 0x00]);
    tlv(SEQUENCE, &body)
}

/// `AlgorithmIdentifier` for `id-ecPublicKey` with the named curve `curve` (RFC 5480 §2.1.1).
fn ec_algorithm(curve: &[u8]) -> Vec<u8> {
    let mut body = tlv(OID, &OID_EC_PUBLIC_KEY);
    body.extend(tlv(OID, curve));
    tlv(SEQUENCE, &body)
}

/// A DER INTEGER holding the unsigned big-endian `magnitude`, with the sign octet DER requires when the high
/// bit is set (X.690 §8.3.2).
fn unsigned_integer(magnitude: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    if magnitude[0] & 0x80 != 0 {
        v.push(0x00);
    }
    v.extend_from_slice(magnitude);
    tlv(INTEGER, &v)
}

/// `subjectPublicKey` BIT STRING holding `contents`, with no unused bits.
fn bit_string(contents: &[u8]) -> Vec<u8> {
    let mut v = vec![0x00];
    v.extend_from_slice(contents);
    tlv(BIT_STRING, &v)
}

/// A `SubjectPublicKeyInfo` for an RSA key with the given modulus.
fn rsa_spki(modulus: &[u8]) -> Vec<u8> {
    let mut key = unsigned_integer(modulus);
    key.extend(unsigned_integer(&[0x01, 0x00, 0x01]));
    let mut body = rsa_algorithm();
    body.extend(bit_string(&tlv(SEQUENCE, &key)));
    tlv(SEQUENCE, &body)
}

/// A `SubjectPublicKeyInfo` for an EC key: the point is `04` and `coordinate_len * 2` filler bytes.
fn ec_spki(curve: &[u8], coordinate_len: usize) -> Vec<u8> {
    let mut point = vec![0x04];
    point.extend(std::iter::repeat_n(0x5A, coordinate_len * 2));
    let mut body = ec_algorithm(curve);
    body.extend(bit_string(&point));
    tlv(SEQUENCE, &body)
}

/// A modulus of `len` bytes whose first byte is `first` and the rest `FF`.
fn modulus(len: usize, first: u8) -> Vec<u8> {
    let mut m = vec![0xFF; len];
    m[0] = first;
    m
}

/// A certificate around `spki`, with filler for everything else.
fn certificate(spki: &[u8], with_version: bool) -> Vec<u8> {
    certificate_with_tail(spki, with_version, &[])
}

/// As [`certificate`], with `tail` (the optional fields after `subjectPublicKeyInfo`) appended to the
/// `TBSCertificate`.
fn certificate_with_tail(spki: &[u8], with_version: bool, tail: &[u8]) -> Vec<u8> {
    let filler_alg = tlv(SEQUENCE, &[0x05, 0x00]);
    let utc = tlv(0x17, b"260101000000Z");
    let mut validity = utc.clone();
    validity.extend(utc);
    let mut tbs = Vec::new();
    if with_version {
        tbs.extend(tlv(0xA0, &[0x02, 0x01, 0x02]));
    }
    tbs.extend(tlv(INTEGER, &[0x01]));
    tbs.extend(&filler_alg);
    tbs.extend(tlv(SEQUENCE, &[]));
    tbs.extend(tlv(SEQUENCE, &validity));
    tbs.extend(tlv(SEQUENCE, &[]));
    tbs.extend_from_slice(spki);
    tbs.extend_from_slice(tail);
    let mut cert = tlv(SEQUENCE, &tbs);
    cert.extend(&filler_alg);
    cert.extend(bit_string(&[0xAA; 8]));
    tlv(SEQUENCE, &cert)
}

fn rsa(bits: usize) -> KeyAlgorithm {
    KeyAlgorithm::Rsa { modulus_bits: bits }
}

#[test]
fn rsa_2048_is_reported_with_its_modulus_size() {
    let cert = certificate(&rsa_spki(&modulus(256, 0xC5)), true);
    assert_eq!(key_algorithm(&cert), rsa(2048));
    assert_eq!(key_algorithm(&cert).to_string(), "RSA 2048");
}

#[test]
fn rsa_3072_is_reported_with_its_modulus_size() {
    let cert = certificate(&rsa_spki(&modulus(384, 0x93)), true);
    assert_eq!(key_algorithm(&cert).to_string(), "RSA 3072");
}

#[test]
fn the_integer_sign_octet_does_not_count_toward_the_bit_length() {
    // A 256-byte modulus with the high bit set is written with a leading 00 (257 content bytes); it is still a
    // 2048-bit modulus, not 2056.
    let spki = rsa_spki(&modulus(256, 0x80));
    assert!(
        spki.windows(5).any(|w| w == [0x02, 0x82, 0x01, 0x01, 0x00]),
        "the constructed INTEGER really carries a sign octet"
    );
    assert_eq!(key_algorithm(&certificate(&spki, true)), rsa(2048));
    // Without the high bit there is no sign octet, and a partly used top byte counts only its used bits.
    assert_eq!(
        key_algorithm(&certificate(&rsa_spki(&modulus(256, 0x01)), true)),
        rsa(2041)
    );
    assert_eq!(
        key_algorithm(&certificate(&rsa_spki(&modulus(256, 0x7F)), true)),
        rsa(2047)
    );
}

#[test]
fn a_certificate_without_the_version_field_is_read_too() {
    let cert = certificate(&rsa_spki(&modulus(256, 0xC5)), false);
    assert_eq!(key_algorithm(&cert), rsa(2048));
}

#[test]
fn ec_p256_and_p384_are_named_from_the_curve_oid() {
    let p256 = certificate(&ec_spki(&OID_SECP256R1, 32), true);
    assert_eq!(
        key_algorithm(&p256),
        KeyAlgorithm::Ec { curve: Curve::P256 }
    );
    assert_eq!(key_algorithm(&p256).to_string(), "EC P-256");
    let p384 = certificate(&ec_spki(&OID_SECP384R1, 48), true);
    assert_eq!(key_algorithm(&p384).to_string(), "EC P-384");
}

#[test]
fn an_unknown_algorithm_oid_is_printed_not_guessed() {
    // 1.2.3.4 is an arbitrary arc that names nothing here.
    let mut body = tlv(SEQUENCE, &tlv(OID, &[0x2A, 0x03, 0x04]));
    body.extend(bit_string(&[0x01, 0x02, 0x03]));
    let cert = certificate(&tlv(SEQUENCE, &body), true);
    assert_eq!(
        key_algorithm(&cert).to_string(),
        "unrecognised algorithm OID 1.2.3.4"
    );
}

#[test]
fn an_oid_that_only_starts_like_rsa_encryption_is_not_rsa() {
    // 1.2.840.113549.1.1.2 shares the first eight content octets with rsaEncryption (…1.1.1); the last arc is
    // arbitrary and nothing is claimed about what it names.
    let mut oid = OID_RSA_ENCRYPTION;
    oid[8] = 0x02;
    let mut body = tlv(SEQUENCE, &tlv(OID, &oid));
    body.extend(bit_string(&[0x01, 0x02, 0x03]));
    let cert = certificate(&tlv(SEQUENCE, &body), true);
    assert_eq!(
        key_algorithm(&cert).to_string(),
        "unrecognised algorithm OID 1.2.840.113549.1.1.2"
    );
}

#[test]
fn a_curve_oid_that_only_starts_like_p256_is_not_p256() {
    // 1.2.840.10045.3.1.8: the last arc of secp256r1 (…3.1.7) changed to an arbitrary one.
    let mut curve = OID_SECP256R1;
    curve[7] = 0x08;
    let cert = certificate(&ec_spki(&curve, 32), true);
    assert_eq!(
        key_algorithm(&cert).to_string(),
        "unrecognised curve OID 1.2.840.10045.3.1.8"
    );
}

#[test]
fn an_unknown_curve_oid_is_printed_not_guessed() {
    let cert = certificate(&ec_spki(&[0x2A, 0x03, 0x04], 32), true);
    assert_eq!(
        key_algorithm(&cert).to_string(),
        "unrecognised curve OID 1.2.3.4"
    );
}

#[test]
fn a_truncated_certificate_is_unreadable_with_its_error_class() {
    let cert = certificate(&rsa_spki(&modulus(256, 0xC5)), true);
    for cut in [cert.len() - 1, cert.len() / 2, 3, 1] {
        match key_algorithm(&cert[..cut]) {
            KeyAlgorithm::Unreadable(why) => {
                assert!(why.contains("truncated"), "cut at {cut}: {why}");
            }
            other => panic!("cut at {cut}: expected unreadable, got {other:?}"),
        }
    }
    assert!(matches!(key_algorithm(&[]), KeyAlgorithm::Unreadable(_)));
}

#[test]
fn trailing_octets_after_the_certificate_are_not_trusted() {
    let mut cert = certificate(&rsa_spki(&modulus(256, 0xC5)), true);
    cert.push(0x00);
    match key_algorithm(&cert) {
        KeyAlgorithm::Unreadable(why) => assert!(why.contains("trailing_data"), "{why}"),
        other => panic!("expected unreadable, got {other:?}"),
    }
}

#[test]
fn a_certificate_that_is_not_a_sequence_is_unreadable() {
    // The reason names the rule. A later check ("tbsCertificate is missing") also gives `Unreadable`, so the
    // class alone would not show that the SEQUENCE check ran.
    match key_algorithm(&tlv(INTEGER, &[0x01])) {
        KeyAlgorithm::Unreadable(why) => assert_eq!(why, "Certificate is not a SEQUENCE"),
        other => panic!("expected unreadable, got {other:?}"),
    }
}

#[test]
fn the_inventory_carries_the_key_and_prints_it() {
    let cert = certificate(&ec_spki(&OID_SECP256R1, 32), true);
    let object = certificate_object(&cert, false);
    let mut steps = vec![(
        h("00 A4 04 00 0B A0 00 00 03 08 00 00 10 00 01 00 00"),
        Reply::Bytes(vec![0x61, 0x00, 0x90, 0x00]),
    )];
    steps.extend(pieces_script(
        h("00 CB 3F FF 05 5C 03 5F C1 05 00"),
        &object,
    ));
    for tag in ["0A", "0B", "01", "0C"] {
        steps.push((
            h(&format!("00 CB 3F FF 05 5C 03 5F C1 {tag} 00")),
            Reply::Bytes(vec![0x6A, 0x82]),
        ));
    }
    let mut mock = Mock::new(steps);
    let inv = inventory(&mut mock).expect("inventory");
    mock.done();
    assert_eq!(
        inv.slots[0].state,
        ObjectState::Populated {
            certificate_len: cert.len(),
            key: KeyAlgorithm::Ec { curve: Curve::P256 },
        }
    );
    let want = format!(
        "certificate present ({} bytes); public key visible: EC P-256",
        cert.len()
    );
    assert!(inv.to_string().contains(&want), "{inv}");
}

/// An `RSAPublicKey` SPKI whose `AlgorithmIdentifier` is `algorithm` (so the parameters can be wrong).
fn rsa_spki_with_algorithm(algorithm: &[u8]) -> Vec<u8> {
    let mut key = unsigned_integer(&modulus(256, 0xC5));
    key.extend(unsigned_integer(&[0x01, 0x00, 0x01]));
    let mut body = algorithm.to_vec();
    body.extend(bit_string(&tlv(SEQUENCE, &key)));
    tlv(SEQUENCE, &body)
}

/// An EC SPKI whose `AlgorithmIdentifier` is `algorithm`.
fn ec_spki_with_algorithm(algorithm: &[u8]) -> Vec<u8> {
    let mut body = algorithm.to_vec();
    let mut point = vec![0x04];
    point.extend([0x5A; 64]);
    body.extend(bit_string(&point));
    tlv(SEQUENCE, &body)
}

fn rsa_alg_with(parameters: &[u8]) -> Vec<u8> {
    let mut body = tlv(OID, &OID_RSA_ENCRYPTION);
    body.extend_from_slice(parameters);
    tlv(SEQUENCE, &body)
}

fn ec_alg_with(parameters: &[u8]) -> Vec<u8> {
    let mut body = tlv(OID, &OID_EC_PUBLIC_KEY);
    body.extend_from_slice(parameters);
    tlv(SEQUENCE, &body)
}

fn non_conforming(cert: &[u8]) -> (&'static str, String, &'static str) {
    match key_algorithm(cert) {
        KeyAlgorithm::NonConformingParameters {
            algorithm,
            found,
            rule,
        } => (algorithm, found, rule),
        other => panic!("expected a non-conforming-parameters finding, got {other:?}"),
    }
}

// RFC 8017 Appendix A.1: the parameters of rsaEncryption SHALL be NULL.

#[test]
fn rsa_with_absent_parameters_is_a_named_finding() {
    let cert = certificate(&rsa_spki_with_algorithm(&rsa_alg_with(&[])), true);
    let (family, found, rule) = non_conforming(&cert);
    assert_eq!((family, found.as_str()), ("RSA", "absent"));
    assert!(rule.contains("RFC 8017") && rule.contains("NULL"), "{rule}");
    assert!(
        key_algorithm(&cert)
            .to_string()
            .starts_with("RSA key with non-conforming parameters (absent)")
    );
}

#[test]
fn rsa_with_parameters_that_are_not_null_is_a_named_finding() {
    for (parameters, expected) in [
        (tlv(INTEGER, &[0x00]), "Universal tag 2 primitive"),
        (tlv(SEQUENCE, &[]), "SEQUENCE"),
        (tlv(OID, &OID_SECP256R1), "Universal tag 6 primitive"),
    ] {
        let cert = certificate(&rsa_spki_with_algorithm(&rsa_alg_with(&parameters)), true);
        let (family, found, _) = non_conforming(&cert);
        assert_eq!((family, found.as_str()), ("RSA", expected));
    }
}

#[test]
fn rsa_with_null_followed_by_another_field_is_a_finding_and_a_bare_null_is_not() {
    let mut parameters = vec![0x05, 0x00];
    parameters.extend(tlv(INTEGER, &[0x01]));
    let cert = certificate(&rsa_spki_with_algorithm(&rsa_alg_with(&parameters)), true);
    assert_eq!(non_conforming(&cert).1, "NULL followed by further fields");
    let ok = certificate(&rsa_spki_with_algorithm(&rsa_alg_with(&[0x05, 0x00])), true);
    assert_eq!(key_algorithm(&ok), rsa(2048));
}

// RFC 5480 §2.1.1: the parameters of id-ecPublicKey MUST always be present, as a namedCurve; implicitCurve
// (NULL) and specifiedCurve (SEQUENCE) MUST NOT be used.

#[test]
fn ec_with_absent_parameters_is_a_named_finding_not_unreadable() {
    let cert = certificate(&ec_spki_with_algorithm(&ec_alg_with(&[])), true);
    let (family, found, rule) = non_conforming(&cert);
    assert_eq!((family, found.as_str()), ("EC", "absent"));
    assert!(
        rule.contains("RFC 5480") && rule.contains("namedCurve"),
        "{rule}"
    );
}

#[test]
fn ec_with_implicit_curve_null_is_a_named_finding() {
    let cert = certificate(&ec_spki_with_algorithm(&ec_alg_with(&[0x05, 0x00])), true);
    assert_eq!(non_conforming(&cert).1, "NULL (implicitCurve)");
}

#[test]
fn ec_with_specified_curve_sequence_is_a_named_finding() {
    // The body of a SpecifiedECDomain is not needed: the CHOICE arm is what RFC 5480 forbids.
    let parameters = tlv(SEQUENCE, &tlv(INTEGER, &[0x01]));
    let cert = certificate(&ec_spki_with_algorithm(&ec_alg_with(&parameters)), true);
    assert_eq!(non_conforming(&cert).1, "SEQUENCE (specifiedCurve)");
}

#[test]
fn ec_with_a_named_curve_and_a_further_field_is_a_finding() {
    let mut parameters = tlv(OID, &OID_SECP256R1);
    parameters.extend([0x05, 0x00]);
    let cert = certificate(&ec_spki_with_algorithm(&ec_alg_with(&parameters)), true);
    assert_eq!(
        non_conforming(&cert).1,
        "Universal tag 6 primitive followed by further fields"
    );
}

#[test]
fn a_named_curve_that_is_unknown_is_still_unrecognised_not_non_conforming() {
    let cert = certificate(&ec_spki(&[0x2A, 0x03, 0x04], 32), true);
    assert!(matches!(
        key_algorithm(&cert),
        KeyAlgorithm::Unrecognised { what: "curve", .. }
    ));
}

// RFC 5280 §4.1: version [0] EXPLICIT (DEFAULT v1), serialNumber, signature, issuer, validity, subject,
// subjectPublicKeyInfo, then issuerUniqueID [1] IMPLICIT, subjectUniqueID [2] IMPLICIT, extensions [3] EXPLICIT.

#[test]
fn a_v3_certificate_with_every_optional_field_is_read_at_the_right_field() {
    // issuerUniqueID: [1] IMPLICIT BIT STRING (81), subjectUniqueID: [2] IMPLICIT BIT STRING (82),
    // extensions: [3] EXPLICIT SEQUENCE OF Extension (A3 30 ...), one basicConstraints-shaped extension.
    let mut tail = tlv(0x81, &[0x00, 0xAB, 0xCD]);
    tail.extend(tlv(0x82, &[0x00, 0xEF]));
    let mut extension = tlv(OID, &[0x55, 0x1D, 0x13]);
    extension.extend(tlv(0x04, &tlv(SEQUENCE, &[])));
    tail.extend(tlv(0xA3, &tlv(SEQUENCE, &tlv(SEQUENCE, &extension))));
    let cert = certificate_with_tail(&rsa_spki(&modulus(256, 0xC5)), true, &tail);
    assert_eq!(key_algorithm(&cert), rsa(2048));
    let cert = certificate_with_tail(&ec_spki(&OID_SECP384R1, 48), true, &tail);
    assert_eq!(key_algorithm(&cert).to_string(), "EC P-384");
    // Only the two unique identifiers, no extensions.
    let ids_only = certificate_with_tail(
        &rsa_spki(&modulus(384, 0x93)),
        true,
        &[tlv(0x81, &[0x00, 0x01]), tlv(0x82, &[0x00, 0x02])].concat(),
    );
    assert_eq!(key_algorithm(&ids_only).to_string(), "RSA 3072");
}

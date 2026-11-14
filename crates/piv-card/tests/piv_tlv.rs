//! The BER-TLV framing of PIV data objects, read with `berkit`: long-form and non-minimal lengths, the indefinite
//! form, trailing bytes, nesting, overruns, a truncation sweep and a small deterministic mutation sweep.
//!
//! Every byte string is constructed. No card was used.
//!
//! The rules come from X.690 (02/2021): §8.1.3.5 (long form, and NOTE 2 that a sender may use more octets than
//! needed, so BER accepts a non-minimal length), §8.1.3.2 a) (a primitive encoding uses the definite form) and
//! §8.1.3.6 (the indefinite form of a constructed encoding, ended by `00 00`, §8.1.5). SP 800-73-5 Part 1 §4.1.1
//! says the PIV objects are encoded "as per" ISO/IEC 8825, with inner tags that do not conform to BER-TLV.
//! Tag `53` has bit 6 clear: it is a primitive identifier, so its length must be definite. Tags `70` and `71`
//! have bit 6 set, so they may be indefinite.

mod common;

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use common::{certificate_object, noise, object_with_cert_info, tlv};
use piv_card::inventory::{HistoryReport, parse_history};
use piv_card::piv::{self, PivError};

const CERT: &[u8] = b"0\x03\x02\x01\x00 constructed";

fn cert_of(object: &[u8]) -> Result<Option<Vec<u8>>, PivError> {
    piv::parse_certificate_object(object)
}

fn tlv_what(r: Result<Option<Vec<u8>>, PivError>) -> &'static str {
    match r {
        Err(PivError::Tlv(what)) => what,
        other => panic!("expected a TLV error, got {other:?}"),
    }
}

/// `53 { 70 <body with the given length octets>, 71 01 00 }` with the 70 length octets written by hand.
fn object_with_70_length(length_octets: &[u8], body: &[u8]) -> Vec<u8> {
    let mut inner = vec![0x70];
    inner.extend(length_octets);
    inner.extend(body);
    inner.extend([0x71, 0x01, 0x00]);
    tlv(0x53, &inner)
}

#[test]
fn a_wrapper_under_another_tag_is_refused_even_when_well_formed() {
    // The same fields as a good object, under tag 54, under the constructed form of 53 (73) and under 70. Without
    // the tag check these would read as a certificate.
    let mut inner = tlv(0x70, CERT);
    inner.extend(tlv(0x71, &[0x00]));
    for outer in [0x54, 0x73, 0x70, 0x13] {
        let object = tlv(outer, &inner);
        assert_eq!(
            tlv_what(cert_of(&object)),
            "expected one tag 53 wrapper",
            "outer tag {outer:02X}"
        );
    }
}

#[test]
fn long_form_lengths_of_one_two_and_three_octets_are_read() {
    // 81 nn, 82 nn nn and 83 nn nn nn on the certificate field, which is how a card sends 128 bytes and more.
    for size in [0x80u16, 0xFF, 0x100, 0x1234] {
        let body = noise(usize::from(size), 7);
        let [hi, lo] = size.to_be_bytes();
        let mut forms = vec![vec![0x82, hi, lo], vec![0x83, 0x00, hi, lo]];
        if size <= 0xFF {
            forms.push(vec![0x81, lo]);
        }
        for lengths in forms {
            let object = object_with_70_length(&lengths, &body);
            assert_eq!(
                cert_of(&object).expect("long form parses"),
                Some(body.clone()),
                "{size} bytes with length octets {lengths:02X?}"
            );
        }
    }
}

#[test]
fn a_non_minimal_length_is_tolerated_as_a_card_may_send_it() {
    // X.690 §8.1.3.5 NOTE 2: 81 05 where 05 would do, and 82 00 05, are BER. berkit refuses them only in DER mode.
    let body = b"abcde";
    for lengths in [&[0x81, 0x05][..], &[0x82, 0x00, 0x05], &[0x84, 0, 0, 0, 5]] {
        let object = object_with_70_length(lengths, body);
        assert_eq!(
            cert_of(&object).expect("BER tolerates it"),
            Some(body.to_vec()),
            "{lengths:02X?}"
        );
    }
    // The wrapper itself may be non-minimal too.
    let inner = [&[0x70, 0x05][..], body, &[0x71, 0x01, 0x00]].concat();
    let mut object = vec![0x53, 0x81, u8::try_from(inner.len()).expect("short")];
    object.extend(inner);
    assert_eq!(cert_of(&object).expect("parses"), Some(body.to_vec()));
}

#[test]
fn an_indefinite_length_on_the_primitive_wrapper_is_refused() {
    // 53 has bit 6 clear, so X.690 §8.1.3.2 a) requires the definite form: berkit reports it.
    let mut object = vec![0x53, 0x80];
    object.extend(tlv(0x70, CERT));
    object.extend([0x00, 0x00]);
    assert_eq!(tlv_what(cert_of(&object)), "indefinite_on_primitive");
}

#[test]
fn an_indefinite_length_on_a_constructed_field_is_allowed_by_ber() {
    // 70 is constructed (bit 6 set), so §8.1.3.6 allows `70 80 ... 00 00`. The contents here are a well-formed
    // encoding (a SEQUENCE), as the walk reads constructed contents.
    let seq = [0x30, 0x03, 0x02, 0x01, 0x00];
    let mut inner = vec![0x70, 0x80];
    inner.extend(seq);
    inner.extend([0x00, 0x00]);
    inner.extend([0x71, 0x01, 0x00]);
    let object = tlv(0x53, &inner);
    assert_eq!(cert_of(&object).expect("parses"), Some(seq.to_vec()));
}

#[test]
fn an_indefinite_constructed_field_without_its_end_of_contents_is_an_error() {
    let mut inner = vec![0x70, 0x80];
    inner.extend([0x30, 0x03, 0x02, 0x01, 0x00]);
    let object = tlv(0x53, &inner);
    assert_eq!(tlv_what(cert_of(&object)), "missing_eoc");
}

#[test]
fn bytes_after_the_wrapper_are_an_error() {
    let mut object = certificate_object(CERT, false);
    object.push(0x00);
    assert_eq!(tlv_what(cert_of(&object)), "expected one tag 53 wrapper");
    // A second complete object after the first.
    let mut two = certificate_object(CERT, false);
    two.extend(certificate_object(CERT, false));
    assert_eq!(tlv_what(cert_of(&two)), "expected one tag 53 wrapper");
}

#[test]
fn a_wrapper_nested_inside_the_wrapper_holds_no_certificate() {
    // 53 { 53 { 70 .. } }: the inner 53 is a field that is not 70, so the object has no certificate.
    let inner = object_with_cert_info(CERT, &[0x00]);
    let object = tlv(0x53, &inner);
    assert!(matches!(
        cert_of(&object),
        Err(PivError::MissingCertificate)
    ));
}

#[test]
fn a_length_that_overruns_the_object_is_an_error() {
    // The wrapper claims more than there is.
    let mut object = certificate_object(CERT, false);
    object[1] += 1;
    assert_eq!(tlv_what(cert_of(&object)), "truncated");
    // A field whose length is more than the wrapper holds.
    let mut inner = vec![0x70, 0x40];
    inner.extend(CERT);
    let object = tlv(0x53, &inner);
    assert_eq!(tlv_what(cert_of(&object)), "truncated");
    // A long-form length that announces more length octets than remain.
    assert_eq!(tlv_what(cert_of(&[0x53, 0x84, 0x00, 0x00])), "truncated");
    // Eight length octets of a value no input holds.
    let huge = [
        0x53, 0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,
    ];
    assert!(matches!(cert_of(&huge), Err(PivError::Tlv(_))));
    // The reserved length octet FF (X.690 §8.1.3.5 c).
    assert_eq!(tlv_what(cert_of(&[0x53, 0xFF, 0x00])), "reserved_length");
}

#[test]
fn every_truncation_of_a_certificate_object_is_a_typed_error() {
    for compressed in [false, true] {
        let object = certificate_object(&noise(300, 3), compressed);
        for cut in 0..object.len() {
            // Must not panic. Only the empty input is `Ok(None)`; every other proper prefix is an error.
            let result = cert_of(&object[..cut]);
            if cut == 0 {
                assert!(matches!(result, Ok(None)));
            } else {
                assert!(
                    matches!(result, Err(PivError::Tlv(_))),
                    "cut at {cut} of {}: {result:?}",
                    object.len()
                );
            }
        }
        assert!(cert_of(&object).is_ok());
    }
}

#[test]
fn every_truncation_of_a_key_history_object_is_unreadable_and_does_not_panic() {
    let mut inner = tlv(0xC1, &[3]);
    inner.extend(tlv(0xC2, &[1]));
    inner.extend(tlv(0xF3, b"http://example.test/x"));
    inner.extend([0xFE, 0x00]);
    let object = tlv(0x53, &inner);
    assert!(matches!(
        parse_history(&object),
        HistoryReport::Present { .. }
    ));
    for cut in 1..object.len() {
        assert!(
            matches!(parse_history(&object[..cut]), HistoryReport::Unreadable(_)),
            "cut at {cut}"
        );
    }
}

#[test]
fn a_key_history_missing_either_count_is_unreadable_and_says_which_rule() {
    // Both counts are mandatory (SP 800-73-5 Part 1 §3.3.3). Each is left out in turn.
    for (kept, which) in [(0xC1u8, "on-card"), (0xC2, "off-card")] {
        let mut inner = tlv(kept, &[2]);
        inner.extend([0xFE, 0x00]);
        match parse_history(&tlv(0x53, &inner)) {
            HistoryReport::Unreadable(why) => {
                assert!(
                    why.contains("a mandatory key count is missing"),
                    "only the {which} count present: {why}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
    // A count that is not one byte is a different finding.
    let mut inner = tlv(0xC1, &[1, 2]);
    inner.extend(tlv(0xC2, &[1]));
    match parse_history(&tlv(0x53, &inner)) {
        HistoryReport::Unreadable(why) => assert!(why.contains("not one byte"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_key_history_with_a_long_form_url_length_is_read() {
    let url = vec![b'u'; 200];
    let mut inner = tlv(0xC1, &[1]);
    inner.extend(tlv(0xC2, &[0]));
    inner.extend(tlv(0xF3, &url));
    inner.extend([0xFE, 0x00]);
    match parse_history(&tlv(0x53, &inner)) {
        HistoryReport::Present {
            off_card_cert_url: Some(u),
            ..
        } => assert_eq!(u.len(), 200),
        other => panic!("{other:?}"),
    }
}

/// xorshift64: deterministic, std only.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("small")).expect("below n")
    }
}

#[test]
fn a_mutation_sweep_never_panics_or_hangs() {
    // A watchdog: the sweep runs in a thread, and the test fails if it does not report within 60 seconds. A panic
    // in the thread drops the sender, which also fails the receive.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
        let mut history = tlv(0xC1, &[3]);
        history.extend(tlv(0xC2, &[1]));
        history.extend(tlv(0xF3, b"http://example.test/x"));
        history.extend([0xFE, 0x00]);
        let seeds = [
            certificate_object(&noise(200, 1), false),
            certificate_object(&noise(200, 2), true),
            tlv(0x53, &history),
            object_with_70_length(&[0x82, 0x00, 0x05], b"abcde"),
        ];
        let mut cases = 0u32;
        for seed in &seeds {
            for _ in 0..4000 {
                let mut m = seed.clone();
                for _ in 0..=rng.below(3) {
                    let at = rng.below(m.len());
                    let byte = u8::try_from(rng.next() & 0xFF).expect("masked");
                    match rng.below(4) {
                        0 => m[at] ^= 1 << rng.below(8),
                        1 => m[at] = byte,
                        2 => m.truncate(at.max(1)),
                        _ => m.insert(at, byte),
                    }
                }
                let _ = piv::parse_certificate_object(&m);
                let _ = parse_history(&m);
                cases += 1;
            }
        }
        tx.send(cases).expect("the test is waiting");
    });
    let cases = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("the mutation sweep hung or panicked");
    assert_eq!(cases, 16_000);
}

#[test]
fn a_stray_end_of_contents_inside_the_wrapper_is_an_error() {
    // `53 04 70 00 00 00`: after the empty certificate field, `00 00` is UNIVERSAL 0 with no indefinite
    // length open, which berkit refuses as `stray_eoc` (the earlier hand-written walk read `00` as a tag).
    let object = [0x53, 0x04, 0x70, 0x00, 0x00, 0x00];
    assert!(matches!(
        piv::parse_certificate_object(&object),
        Err(PivError::Tlv(_))
    ));
}

#[test]
fn a_multi_byte_tag_inside_the_wrapper_is_skipped_not_misread() {
    // `5F 20 01 AA` is a field whose tag is the two octets `5F 20` (low five bits of the first octet are 1F), then
    // `70 03 ...` is the certificate. The multi-byte tag must not be read as `5F` plus a length.
    let cert = [0x30, 0x00, 0x00];
    let mut inner = vec![0x5F, 0x20, 0x01, 0xAA];
    inner.extend(tlv(0x70, &cert));
    let object = tlv(0x53, &inner);
    assert_eq!(
        piv::parse_certificate_object(&object).expect("a certificate follows the unknown field"),
        Some(cert.to_vec())
    );
}

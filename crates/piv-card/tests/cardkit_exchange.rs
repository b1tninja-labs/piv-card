//! Commands run through `apdu-exchange` over a scripted transport: the exact bytes sent, objects
//! longer than 256 bytes, and the decoding that follows. No card or reader is used.
//!
//! Every byte string is `constructed` unless a comment says `from SP 800-73-5 Part 2 <section>`.
//! Nothing here comes from a real card.

mod common;

use apdu_exchange::Error as ExchangeError;
use common::{
    Mock, MockError, Reply, certificate_object, h, noise, object_with_cert_info, pieces_script,
};
use piv_card::apdu::{StatusWord, Transmit};
use piv_card::piv::{
    self, CommandError, OBJ_CARD_AUTH, OBJ_PIV_AUTH, PivError, parse_certificate_object,
    read_object, select,
};
use piv_card::reader::PCSC_CAPABILITIES;

/// GET DATA for 5FC105, from SP 800-73-5 Part 2 §3.1.2 (syntax) with Le `00`.
const GET_DATA_5FC105: &str = "00 CB 3F FF 05 5C 03 5F C1 05 00";
/// SELECT of the PIV AID, from SP 800-73-5 Part 2 §3.1.1 (syntax) and Part 1 §2.2 (AID), Le `00`.
const SELECT_PIV: &str = "00 A4 04 00 0B A0 00 00 03 08 00 00 10 00 01 00 00";

fn ok(bytes: &[u8]) -> Reply {
    let mut reply = bytes.to_vec();
    reply.extend([0x90, 0x00]);
    Reply::Bytes(reply)
}

fn sw(word: u16) -> Reply {
    Reply::Bytes(word.to_be_bytes().to_vec())
}

/// An object of exactly 1,856 bytes: the recommended certificate size of SP 800-73-5 Part 1
/// Appendix A (Tables 11, 16 to 18). The certificate bytes are constructed.
fn object_of_1856_bytes() -> (Vec<u8>, Vec<u8>) {
    // 53 82 LL LL (4) + 70 82 LL LL (4) + 71 01 00 (3) + FE 00 (2) = 13 bytes of framing.
    let cert = noise(1856 - 13, 7);
    let object = certificate_object(&cert, false);
    assert_eq!(object.len(), 1856);
    (cert, object)
}

#[test]
fn select_sends_the_piv_aid_and_returns_the_response_data() {
    let steps = vec![(h(SELECT_PIV), ok(&[0x61, 0x00]))];
    let mut card = Mock::new(steps);
    let data = select(&mut card).expect("select succeeds");
    assert_eq!(data, [0x61, 0x00]);
    card.done();
}

#[test]
fn select_reports_a_status_other_than_9000() {
    // 6A 82 is "application not found" after SELECT (Part 2 §3.1.1).
    let mut card = Mock::new(vec![(h(SELECT_PIV), sw(0x6A82))]);
    let err = select(&mut card).expect_err("the card refuses");
    assert!(
        matches!(err, CommandError::Status(StatusWord(0x6A82))),
        "{err}"
    );
    card.done();
}

#[test]
fn get_data_reads_a_1856_byte_object_delivered_in_61xx_pieces() {
    let (cert, object) = object_of_1856_bytes();
    let script = pieces_script(h(GET_DATA_5FC105), &object);
    // 1856 = 7 * 256 + 64: the command plus seven GET RESPONSE commands.
    assert_eq!(script.len(), 8);
    assert_eq!(script[1].0, h("00 C0 00 00 00"));
    assert_eq!(script[7].0, h("00 C0 00 00 40"));
    let mut card = Mock::new(script);
    let read = read_object(&mut card, OBJ_PIV_AUTH).expect("the whole object is read");
    assert_eq!(read.len(), 1856);
    assert_eq!(read, object);
    card.done();
    assert_eq!(parse_certificate_object(&read).expect("parses"), Some(cert));
}

#[test]
fn a_gzip_compressed_certificate_longer_than_one_response_is_read_and_inflated() {
    // 71 01 01. The noise does not compress, so the object is longer than the 1,856 bytes above.
    let cert = noise(1843, 11);
    let object = certificate_object(&cert, true);
    assert!(object.len() > 1856, "object is {} bytes", object.len());
    assert!(object.windows(3).any(|w| w == [0x71, 0x01, 0x01]));
    let script = pieces_script(h(GET_DATA_5FC105), &object);
    assert!(script.len() > 7);
    let mut card = Mock::new(script);
    let read = read_object(&mut card, OBJ_PIV_AUTH).expect("the whole object is read");
    assert_eq!(read, object);
    card.done();
    assert_eq!(
        parse_certificate_object(&read).expect("inflates"),
        Some(cert)
    );
}

#[test]
fn a_short_object_needs_one_command_and_no_get_response() {
    let object = certificate_object(&noise(100, 3), false);
    assert!(object.len() <= 256);
    let mut card = Mock::new(pieces_script(h(GET_DATA_5FC105), &object));
    assert_eq!(read_object(&mut card, OBJ_PIV_AUTH).expect("reads"), object);
    assert_eq!(card.received(), 1);
    card.done();
}

#[test]
fn an_empty_object_reads_as_an_unpopulated_slot() {
    // 53 00 with 90 00. Constructed; SP 800-73-5 Part 1 §4.1.1 covers only the pre-issuance case.
    let mut card = Mock::new(vec![(
        h("00 CB 3F FF 05 5C 03 5F C1 01 00"),
        ok(&[0x53, 0x00]),
    )]);
    let read = read_object(&mut card, OBJ_CARD_AUTH).expect("reads");
    assert_eq!(read, [0x53, 0x00]);
    card.done();
    assert_eq!(parse_certificate_object(&read).expect("parses"), None);
}

#[test]
fn an_object_cut_short_by_the_card_is_a_tlv_error() {
    // constructed: the length says 0x0100 bytes of value and the card sent 3 with 90 00.
    let mut card = Mock::new(vec![(
        h(GET_DATA_5FC105),
        ok(&[0x53, 0x82, 0x01, 0x00, 0x70, 0x01, 0x02]),
    )]);
    let read = read_object(&mut card, OBJ_PIV_AUTH).expect("the exchange itself succeeds");
    card.done();
    assert!(matches!(
        parse_certificate_object(&read),
        Err(PivError::Tlv(_))
    ));
}

#[test]
fn a_corrupt_gzip_stream_is_reported_after_a_multi_piece_read() {
    // 71 01 01 over bytes that are not gzip, longer than one response. Constructed.
    let object = object_with_cert_info(&noise(600, 5), &[0x01]);
    let mut card = Mock::new(pieces_script(h(GET_DATA_5FC105), &object));
    let read = read_object(&mut card, OBJ_PIV_AUTH).expect("reads");
    card.done();
    assert!(read.len() > 256);
    assert!(matches!(
        parse_certificate_object(&read),
        Err(PivError::Decompress(_))
    ));
}

#[test]
fn a_cert_info_with_reserved_bits_is_rejected_not_read_as_uncompressed() {
    // 71 01 03: b1 set (gzip) and b2 set (reserved). SP 800-73-5 Part 1 Appendix A: only 00 and
    // 01 are legal. Constructed.
    let object = object_with_cert_info(b"constructed certificate bytes", &[0x03]);
    let mut card = Mock::new(vec![(h(GET_DATA_5FC105), ok(&object))]);
    let read = read_object(&mut card, OBJ_PIV_AUTH).expect("reads");
    card.done();
    assert!(matches!(
        parse_certificate_object(&read),
        Err(PivError::CertInfo(
            piv_model::CertInfoError::ReservedBitsSet(0x03)
        ))
    ));
}

#[test]
fn an_object_with_no_certificate_that_is_not_53_00_is_an_error() {
    // constructed: 53 02 FE 00 with 90 00.
    let mut card = Mock::new(vec![(h(GET_DATA_5FC105), ok(&[0x53, 0x02, 0xFE, 0x00]))]);
    let read = read_object(&mut card, OBJ_PIV_AUTH).expect("reads");
    card.done();
    assert!(matches!(
        parse_certificate_object(&read),
        Err(PivError::MissingCertificate)
    ));
}

#[test]
fn a_missing_object_is_a_status_error() {
    // 6A 82 is "data object not found" after GET DATA (Part 2 §3.1.2).
    let mut card = Mock::new(vec![(h(GET_DATA_5FC105), sw(0x6A82))]);
    let err = read_object(&mut card, OBJ_PIV_AUTH).expect_err("not found");
    assert!(
        matches!(err, CommandError::Status(StatusWord(0x6A82))),
        "{err}"
    );
    card.done();
}

#[test]
fn a_failure_after_the_first_piece_is_a_status_error_not_a_short_object() {
    // 256 bytes and 61 00, then the card refuses GET RESPONSE with 6A 82. Constructed.
    let mut first = noise(256, 1);
    first.extend([0x61, 0x00]);
    let mut card = Mock::new(vec![
        (h(GET_DATA_5FC105), Reply::Bytes(first)),
        (h("00 C0 00 00 00"), sw(0x6A82)),
    ]);
    let err = read_object(&mut card, OBJ_PIV_AUTH).expect_err("the object is incomplete");
    assert!(
        matches!(err, CommandError::Status(StatusWord(0x6A82))),
        "{err}"
    );
    card.done();
}

#[test]
fn a_wrong_le_is_corrected_once_and_the_data_returned() {
    // 6C 18: resend with Le 18. ISO/IEC 7816-4 (not in corpus); SP 800-73-5 Part 2 never uses 6Cxx.
    // The command is a read, so sending it twice is safe. Constructed.
    let object = [0x53, 0x00];
    let steps = vec![
        (h(GET_DATA_5FC105), sw(0x6C18)),
        (h("00 CB 3F FF 05 5C 03 5F C1 05 18"), ok(&object)),
    ];
    let mut card = Mock::new(steps);
    assert_eq!(read_object(&mut card, OBJ_PIV_AUTH).expect("reads"), object);
    card.done();
}

#[test]
fn a_transport_failure_is_passed_through_unchanged() {
    let mut card = Mock::new(vec![(h(GET_DATA_5FC105), Reply::Fail(MockError(9)))]);
    let err = read_object(&mut card, OBJ_PIV_AUTH).expect_err("transport fails");
    assert!(
        matches!(
            err,
            CommandError::Exchange(ExchangeError::Transport(MockError(9)))
        ),
        "{err}"
    );
    card.done();
}

#[test]
fn the_mock_fails_when_the_bytes_sent_differ_from_the_script() {
    // The mock panics on a different command; catch that, so the other tests are known to be
    // able to fail. Here the script expects the 5FC101 object and the code asks for 5FC105.
    let result = std::panic::catch_unwind(|| {
        let mut card = Mock::new(vec![(
            h("00 CB 3F FF 05 5C 03 5F C1 01 00"),
            ok(&[0x53, 0x00]),
        )]);
        let _ = read_object(&mut card, OBJ_PIV_AUTH);
    });
    assert!(result.is_err(), "a command that differs must fail the test");
}

#[test]
fn the_mock_fails_when_the_code_stops_before_the_script_ends() {
    let result = std::panic::catch_unwind(|| {
        let card = Mock::new(vec![(h(SELECT_PIV), ok(&[]))]);
        card.done();
    });
    assert!(result.is_err());
}

#[test]
fn the_pcsc_capabilities_are_the_pcsc_crate_limits_and_leave_61xx_to_the_host() {
    // pcsc 2.9.0 src/lib.rs: MAX_BUFFER_SIZE is the "maximum amount of bytes in a short APDU
    // command or response" and is 264 (pcsc-sys 1.3.0).
    assert_eq!(pcsc::MAX_BUFFER_SIZE, 264);
    assert_eq!(PCSC_CAPABILITIES.max_command, pcsc::MAX_BUFFER_SIZE);
    assert_eq!(PCSC_CAPABILITIES.max_response, pcsc::MAX_BUFFER_SIZE);
    // The mock reports exactly these, so the tests above run under the reader's limits.
    let caps = Mock::new(Vec::new()).capabilities();
    assert_eq!(caps, PCSC_CAPABILITIES);
    assert!(!caps.extended);
    assert!(!caps.reader_resolves);
}

#[test]
fn the_object_constants_are_the_piv_model_objects() {
    assert_eq!(piv::OBJ_CARD_AUTH.tag().as_bytes(), [0x5F, 0xC1, 0x01]);
    assert_eq!(piv::OBJ_PIV_AUTH.tag().as_bytes(), [0x5F, 0xC1, 0x05]);
}

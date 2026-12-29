//! PIV command encoding and certificate-object decoding, through the public API only.
//! No card is needed for these tests.

mod common;

use common::{certificate_object, h, hex, object_with_cert_info, tlv};
use piv_card::apdu::{Command, Form, Response, StatusWord};
use piv_card::piv::{
    self, OBJ_CARD_AUTH, OBJ_KEY_MANAGEMENT, OBJ_PIV_AUTH, OBJ_SIGNATURE, PivError,
};
use piv_model::DataObject;

/// Encodes a command in the short form, as it goes to the card.
fn encode(command: &Command<'_>) -> Vec<u8> {
    let mut buf = [0u8; 300];
    let n = command
        .encode_into(Form::Short, &mut buf)
        .expect("test commands fit a short APDU");
    buf[..n].to_vec()
}

#[test]
fn select_piv_matches_the_wire_bytes() {
    // 00 A4 04 00 0B <AID> 00: SP 800-73-5 Part 2 §3.1.1 with the AID of Part 1 §2.2.
    let bytes = encode(&piv::select_piv());
    assert_eq!(bytes[..5], [0x00, 0xA4, 0x04, 0x00, 0x0B]);
    assert_eq!(bytes[5..16], piv::PIV_AID);
    assert_eq!(bytes.last(), Some(&0x00));
}

#[test]
fn get_data_for_the_card_authentication_object_matches_the_wire_bytes() {
    // SP 800-73-5 Part 2 §3.1.2: Lc is 05 for a three-byte tag (footnote 6). An earlier version of this comment said
    // the same bytes appeared in a card trace; no trace is kept in this repository.
    assert_eq!(
        encode(&piv::get_data(OBJ_CARD_AUTH).command()),
        [
            0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x01, 0x00
        ]
    );
}

#[test]
fn command_rejects_data_longer_than_a_short_apdu() {
    // Now apdu-core's rule: the check moved from `Command::new` to `encode_into`.
    let too_long = vec![0u8; 256];
    let mut buf = [0u8; 400];
    let long = Command::new(0, 0, 0, 0).with_data(&too_long);
    assert!(long.encode_into(Form::Short, &mut buf).is_err());
    let fits = Command::new(0, 0, 0, 0).with_data(&too_long[..255]);
    assert!(fits.encode_into(Form::Short, &mut buf).is_ok());
}

#[test]
fn response_splits_data_from_status() {
    let r = Response::parse(&[0xAA, 0xBB, 0x90, 0x00]).expect("four bytes parse");
    assert_eq!(r.data, [0xAA, 0xBB]);
    assert!(r.status.is_success());
    let warn = Response::parse(&[0x63, 0xC2]).expect("two bytes parse");
    assert_eq!(warn.data, Vec::<u8>::new());
    assert!(!warn.status.is_success());
    assert_eq!(u16::from(warn.status), 0x63C2);
    assert_eq!(warn.status, StatusWord(0x63C2));
    assert!(Response::parse(&[0x90]).is_err());
}

#[test]
fn empty_object_is_an_unpopulated_slot() {
    assert_eq!(
        piv::parse_certificate_object(&[0x53, 0x00]).expect("empty object parses"),
        None
    );
    assert_eq!(
        piv::parse_certificate_object(&[]).expect("no bytes parses"),
        None
    );
}

#[test]
fn uncompressed_certificate_is_returned_as_is() {
    let cert = b"0\x82\x01\x00fake-der-bytes";
    let object = certificate_object(cert, false);
    assert_eq!(
        piv::parse_certificate_object(&object).expect("parses"),
        Some(cert.to_vec())
    );
}

#[test]
fn gzip_compressed_certificate_is_inflated() {
    // A 1 KiB certificate is long enough to need the two-byte BER length on the outer TLV.
    let cert: Vec<u8> = (0..1024u32)
        .map(|i| u8::try_from(i % 251).expect("below 251"))
        .collect();
    let object = certificate_object(&cert, true);
    assert!(
        object.len() > 0x100,
        "test object should need a long-form length"
    );
    assert_eq!(
        piv::parse_certificate_object(&object).expect("inflates"),
        Some(cert)
    );
}

#[test]
fn corrupt_gzip_is_reported_not_returned() {
    let mut inner = tlv(0x70, b"not gzip at all");
    inner.extend(tlv(0x71, &[0x01]));
    let object = tlv(0x53, &inner);
    assert!(matches!(
        piv::parse_certificate_object(&object),
        Err(PivError::Decompress(_))
    ));
}

#[test]
fn truncated_object_is_a_tlv_error() {
    // Claims 0x10 bytes of value and provides three.
    assert!(matches!(
        piv::parse_certificate_object(&[0x53, 0x10, 0x01, 0x02, 0x03]),
        Err(PivError::Tlv(_))
    ));
}

// New with the move onto cardkit.

#[test]
fn only_cert_info_00_and_01_are_accepted() {
    // SP 800-73-5 Part 1 Appendix A, after Table 40: CertInfo SHALL be 0x00 or 0x01. The
    // certificate body is constructed. Every one of the 256 values is tried.
    let cert = b"0\x03\x02\x01\x00 constructed";
    for info in 0..=255u8 {
        let object = object_with_cert_info(cert, &[info]);
        let parsed = piv::parse_certificate_object(&object);
        match info {
            0x00 => assert_eq!(parsed.expect("00 is uncompressed"), Some(cert.to_vec())),
            // 0x01 means gzip and `cert` is not gzip, so it is a Decompress error, which also
            // shows that 01 was read as "compressed".
            0x01 => assert!(matches!(parsed, Err(PivError::Decompress(_))), "{info:02X}"),
            _ => assert!(
                matches!(parsed, Err(PivError::CertInfo(_))),
                "CertInfo {info:02X} must be rejected, got {parsed:?}"
            ),
        }
    }
}

#[test]
fn cert_info_of_the_wrong_length_is_an_error() {
    let cert = b"constructed";
    for info in [&[][..], &[0x00, 0x00][..]] {
        let object = object_with_cert_info(cert, info);
        assert!(
            matches!(
                piv::parse_certificate_object(&object),
                Err(PivError::CertInfo(_))
            ),
            "CertInfo of {} bytes",
            info.len()
        );
    }
}

#[test]
fn a_non_empty_object_without_tag_70_is_an_error() {
    // constructed: 53 { 71 00, FE 00 } has a CertInfo and an error detection code but no certificate.
    let object = tlv(0x53, &[0x71, 0x01, 0x00, 0xFE, 0x00]);
    assert!(matches!(
        piv::parse_certificate_object(&object),
        Err(PivError::MissingCertificate)
    ));
    // constructed: 53 { FE 00 }
    assert!(matches!(
        piv::parse_certificate_object(&[0x53, 0x02, 0xFE, 0x00]),
        Err(PivError::MissingCertificate)
    ));
}

#[test]
fn only_the_zero_length_object_is_empty() {
    // 53 00 is the empty object (SP 800-73-5 Part 1 §4.1.1, pre-issuance case). The same empty
    // value in the long form of the length is not the object piv-model names, and holds no
    // certificate, so it is an error. Constructed.
    assert!(matches!(
        piv::parse_certificate_object(&[0x53, 0x81, 0x00]),
        Err(PivError::MissingCertificate)
    ));
}

#[test]
fn wrapper_other_than_53_is_a_tlv_error() {
    // constructed: tag 70 at the top level, not wrapped in 53
    let object = tlv(0x70, b"cert");
    assert!(matches!(
        piv::parse_certificate_object(&object),
        Err(PivError::Tlv(_))
    ));
}

#[test]
fn the_aid_is_the_one_of_part_1_section_2_2() {
    // SP 800-73-5 Part 1 §2.2: A0 00 00 03 08 00 00 10 00 01 00.
    assert_eq!(piv::PIV_AID.to_vec(), h("A0 00 00 03 08 00 00 10 00 01 00"));
}

#[test]
fn certificate_objects_use_the_tags_of_part_1_table_3() {
    // SP 800-73-5 Part 1 Table 3 and Table 8: 5FC105 is 9A, 5FC10A is 9C, 5FC10B is 9D and
    // 5FC101 is 9E. The command bytes are constructed from the Part 2 §3.1.2 syntax.
    let cases = [
        (OBJ_PIV_AUTH, "00 CB 3F FF 05 5C 03 5F C1 05 00"),
        (OBJ_SIGNATURE, "00 CB 3F FF 05 5C 03 5F C1 0A 00"),
        (OBJ_KEY_MANAGEMENT, "00 CB 3F FF 05 5C 03 5F C1 0B 00"),
        (OBJ_CARD_AUTH, "00 CB 3F FF 05 5C 03 5F C1 01 00"),
    ];
    for (object, expected) in cases {
        let bytes = encode(&piv::get_data(object).command());
        assert_eq!(hex(&bytes), expected, "{}", object.name());
    }
}

#[test]
fn get_data_handles_tags_shorter_than_three_bytes() {
    // The Discovery Object has the one-byte tag 7E, the BIT group template the two-byte 7F61
    // (SP 800-73-5 Part 1 Table 3; Part 2 §3.1.2 footnote 6 gives Lc 3 and 4). Constructed.
    assert_eq!(
        hex(&encode(&piv::get_data(DataObject::Discovery).command())),
        "00 CB 3F FF 03 5C 01 7E 00"
    );
    assert_eq!(
        hex(&encode(
            &piv::get_data(DataObject::BitGroupTemplate).command()
        )),
        "00 CB 3F FF 04 5C 02 7F 61 00"
    );
}

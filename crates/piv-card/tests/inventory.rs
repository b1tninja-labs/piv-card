//! The read-only inventory, the PIN-status probe and the status-word explanations, over a scripted card.
//!
//! Every byte string is constructed. The shapes are ones a PIV card can present: all four certificate objects
//! present but empty, only some populated, or some absent. No card was used here.

mod common;

use common::{Mock, Reply, certificate_object, h, noise, pieces_script, tlv};
use piv_card::explain::{Coverage, explain};
use piv_card::inventory::{
    HistoryReport, InventoryError, ObjectState, PinStatus, PrivateKeyView, PublicKeyView,
    inventory, parse_history, pin_status,
};
use piv_model::{Command, KeyRef, StatusKind, StatusWord};

const SELECT_PIV: &str = "00 A4 04 00 0B A0 00 00 03 08 00 00 10 00 01 00 00";
/// GET DATA with the tag list `5C 03 5F C1 xx`, Le `00` (SP 800-73-5 Part 2 §3.1.2).
fn get_data(tag_low: &str) -> Vec<u8> {
    h(&format!("00 CB 3F FF 05 5C 03 5F C1 {tag_low} 00"))
}

const T_9A: &str = "05";
const T_9C: &str = "0A";
const T_9D: &str = "0B";
const T_9E: &str = "01";
const T_HISTORY: &str = "0C";

fn ok(bytes: &[u8]) -> Reply {
    let mut r = bytes.to_vec();
    r.extend([0x90, 0x00]);
    Reply::Bytes(r)
}

fn sw(word: u16) -> Reply {
    Reply::Bytes(word.to_be_bytes().to_vec())
}

fn empty_object() -> Vec<u8> {
    vec![0x53, 0x00]
}

fn key_history(on: u8, off: u8, url: Option<&str>) -> Vec<u8> {
    let mut inner = tlv(0xC1, &[on]);
    inner.extend(tlv(0xC2, &[off]));
    if let Some(u) = url {
        inner.extend(tlv(0xF3, u.as_bytes()));
    }
    inner.extend([0xFE, 0x00]);
    tlv(0x53, &inner)
}

/// The steps for one GET DATA: an object answer longer than a response goes out in 256-byte pieces with GET
/// RESPONSE between them, as a real card delivers it (Part 2 Appendix A.4.1); anything else is one step.
fn steps_for(command: Vec<u8>, reply: Reply) -> Vec<(Vec<u8>, Reply)> {
    match reply {
        Reply::Bytes(b) if b.len() > 2 && b.ends_with(&[0x90, 0x00]) => {
            pieces_script(command, &b[..b.len() - 2])
        }
        other => vec![(command, other)],
    }
}

/// A card script: SELECT, then the four certificate objects in order 9A, 9C, 9D, 9E, then Key History.
fn card(objects: [Reply; 4], history: Reply) -> Mock {
    let [a, c, d, e] = objects;
    let mut steps = vec![(h(SELECT_PIV), ok(&[0x61, 0x00]))];
    for (tag, reply) in [
        (T_9A, a),
        (T_9C, c),
        (T_9D, d),
        (T_9E, e),
        (T_HISTORY, history),
    ] {
        steps.extend(steps_for(get_data(tag), reply));
    }
    Mock::new(steps)
}

fn cert(seed: u32) -> Reply {
    ok(&certificate_object(&noise(300, seed), false))
}

#[test]
fn a_card_with_only_9e_populated_reports_the_other_slots_as_empty_and_unknown() {
    // A card with only 9E populated: 9E holds a certificate, the others exist but are `53 00`.
    let mut mock = card(
        [
            ok(&empty_object()),
            ok(&empty_object()),
            ok(&empty_object()),
            cert(1),
        ],
        sw(0x6A82),
    );
    let inv = inventory(&mut mock).expect("inventory");
    mock.done();
    let states: Vec<_> = inv.slots.iter().map(|s| &s.state).collect();
    assert_eq!(states[0], &ObjectState::Empty);
    assert_eq!(states[1], &ObjectState::Empty);
    assert_eq!(states[2], &ObjectState::Empty);
    assert!(matches!(
        states[3],
        ObjectState::Populated {
            certificate_len: 300,
            ..
        }
    ));
    // Empty means "cannot see", never "no key": the public key is not readable and nothing claims otherwise.
    assert_eq!(inv.slots[2].public_key, PublicKeyView::NotReadable);
    assert_eq!(inv.slots[3].public_key, PublicKeyView::InCertificate);
    assert!(
        inv.slots
            .iter()
            .all(|s| s.private_key == PrivateKeyView::NotProbed)
    );
    assert_eq!(inv.history, HistoryReport::NotFound);
}

#[test]
fn slots_are_reported_with_their_key_references_in_order() {
    let mut mock = card(
        [cert(1), cert(2), cert(3), cert(4)],
        ok(&key_history(0, 0, None)),
    );
    let inv = inventory(&mut mock).expect("inventory");
    let refs: Vec<u8> = inv.slots.iter().map(|s| s.key_ref.value()).collect();
    assert_eq!(refs, [0x9A, 0x9C, 0x9D, 0x9E]);
}

#[test]
fn a_populated_9d_beside_a_populated_9e_and_two_absent_objects() {
    let mut mock = card(
        [sw(0x6A82), sw(0x6A82), cert(3), cert(4)],
        ok(&key_history(0, 0, None)),
    );
    let inv = inventory(&mut mock).expect("inventory");
    assert_eq!(inv.slots[0].state, ObjectState::NotFound);
    assert!(matches!(inv.slots[2].state, ObjectState::Populated { .. }));
    let text = inv.to_string();
    assert!(
        text.contains("9D") && text.contains("public key visible"),
        "{text}"
    );
    assert!(text.contains("private keys: not tested"), "{text}");
}

#[test]
fn a_gzip_certificate_is_measured_after_inflating() {
    let der = noise(500, 9);
    let mut mock = card(
        [
            ok(&certificate_object(&der, true)),
            sw(0x6A82),
            sw(0x6A82),
            sw(0x6A82),
        ],
        sw(0x6A82),
    );
    let inv = inventory(&mut mock).expect("inventory");
    assert!(matches!(
        inv.slots[0].state,
        ObjectState::Populated {
            certificate_len: 500,
            ..
        }
    ));
}

#[test]
fn a_refusal_of_one_object_does_not_stop_the_rest() {
    let mut mock = card([sw(0x6982), sw(0x6A81), cert(3), cert(4)], sw(0x6A82));
    let inv = inventory(&mut mock).expect("inventory");
    mock.done();
    assert_eq!(inv.slots[0].state, ObjectState::AccessDenied);
    assert_eq!(inv.slots[1].state, ObjectState::Refused(StatusWord(0x6A81)));
    assert!(matches!(inv.slots[3].state, ObjectState::Populated { .. }));
}

#[test]
fn a_malformed_object_is_reported_not_trusted() {
    // `53 03 71 01 07` has a CertInfo with a reserved bit and no certificate.
    let mut mock = card(
        [
            ok(&[0x53, 0x03, 0x71, 0x01, 0x07]),
            sw(0x6A82),
            sw(0x6A82),
            sw(0x6A82),
        ],
        sw(0x6A82),
    );
    let inv = inventory(&mut mock).expect("inventory");
    assert!(matches!(inv.slots[0].state, ObjectState::Malformed(_)));
    assert_eq!(inv.slots[0].public_key, PublicKeyView::NotReadable);
}

#[test]
fn select_refused_means_no_piv_application() {
    // The Microsoft Virtual Smart Card has no PIV application; the word is Part 2 §3.1.1 "not found".
    let mut mock = Mock::new(vec![(h(SELECT_PIV), sw(0x6A82))]);
    let err = inventory(&mut mock).expect_err("not a PIV card");
    assert!(matches!(
        err,
        InventoryError::NoPivApplication(StatusWord(0x6A82))
    ));
    mock.done();
}

#[test]
fn key_history_names_the_retired_key_references_by_the_rule_of_part_1() {
    // Part 1 §3.3.3: on-card certificates take the lowest references (82, 83, ...), off-card the highest
    // (95, 94, ...).
    let report = parse_history(&key_history(5, 3, Some("http://example.test/abcd")));
    let HistoryReport::Present {
        with_on_card_certs,
        with_off_card_certs,
        off_card_cert_url,
    } = &report
    else {
        panic!("{report:?}");
    };
    assert_eq!((*with_on_card_certs, *with_off_card_certs), (5, 3));
    assert_eq!(
        off_card_cert_url.as_deref(),
        Some("http://example.test/abcd")
    );
    let on: Vec<u8> = report
        .on_card_key_refs()
        .iter()
        .map(|k| k.value())
        .collect();
    let off: Vec<u8> = report
        .off_card_key_refs()
        .iter()
        .map(|k| k.value())
        .collect();
    assert_eq!(on, [0x82, 0x83, 0x84, 0x85, 0x86]);
    assert_eq!(off, [0x95, 0x94, 0x93]);
}

#[test]
fn a_key_history_without_its_counts_is_unreadable() {
    let object = tlv(0x53, &[0xFE, 0x00]);
    assert!(matches!(
        parse_history(&object),
        HistoryReport::Unreadable(_)
    ));
}

#[test]
fn pin_status_reads_the_counter_with_verify_and_no_data() {
    // `00 20 00 80`: VERIFY, P1 00, P2 80, no data (SP 800-73-5 Part 2 §3.2.1).
    for (reply, want) in [
        (0x63C3, PinStatus::RetriesLeft(3)),
        (0x9000, PinStatus::Verified),
        (0x6983, PinStatus::Blocked),
        (0x6300, PinStatus::Other(StatusWord(0x6300))),
    ] {
        let mut mock = Mock::new(vec![(h("00 20 00 80"), sw(reply))]);
        assert_eq!(pin_status(&mut mock).expect("exchange"), want);
        mock.done();
    }
}

#[test]
fn a_word_is_explained_for_the_command_that_returned_it() {
    let after_select = explain(Command::Select, StatusWord(0x6A82));
    let after_get_data = explain(Command::GetData, StatusWord(0x6A82));
    assert_eq!(after_select.text, "PIV application not found");
    assert_eq!(after_get_data.text, "data object not found");
    assert_eq!(after_get_data.coverage, Coverage::ListedForCommand);
}

#[test]
fn a_counter_word_says_how_many_tries_are_left() {
    let e = explain(Command::Verify, StatusWord(0x63C2));
    assert_eq!(e.kind, StatusKind::RetriesLeft(2));
    assert!(e.text.contains('2'), "{}", e.text);
}

#[test]
fn a_word_not_in_part_2_for_the_command_is_flagged_not_explained_away() {
    // 63 CX is a VERIFY word. Part 2 §3.2.4 lists no counter for GENERAL AUTHENTICATE, so a card that answers
    // with one is going beyond the table, and the explanation says so.
    let e = explain(Command::GeneralAuthenticate, StatusWord(0x63C1));
    assert_eq!(e.coverage, Coverage::ListedOnlyInTable7);
    assert!(e.text.contains("does not list"), "{}", e.text);
}

#[test]
fn a_word_outside_table_7_is_named_vendor_specific() {
    let e = explain(Command::GeneralAuthenticate, StatusWord(0x6700));
    assert_eq!(e.coverage, Coverage::NotInStandard);
    assert!(e.text.contains("not in SP 800-73-5"), "{}", e.text);
}

#[test]
fn the_inventory_reads_no_key_and_sends_no_authentication() {
    // The script holds only SELECT and GET DATA. A VERIFY, GENERAL AUTHENTICATE or PUT DATA would panic the
    // mock as an unexpected command, so passing means none was sent.
    let mut mock = card(
        [cert(1), cert(2), cert(3), cert(4)],
        ok(&key_history(0, 0, None)),
    );
    inventory(&mut mock).expect("inventory");
    mock.done();
}

#[test]
fn an_empty_key_history_object_records_no_retired_keys() {
    // The Key History object of a card that records no retired keys reads as `53 00` (seen once on a real card).
    assert_eq!(parse_history(&[0x53, 0x00]), HistoryReport::Empty);
    assert_eq!(
        HistoryReport::Empty.on_card_key_refs(),
        Vec::<KeyRef>::new()
    );
    assert_eq!(
        HistoryReport::Empty.off_card_key_refs(),
        Vec::<KeyRef>::new()
    );
}

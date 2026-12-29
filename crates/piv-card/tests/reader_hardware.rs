//! Tests that need a PC/SC service and a reader. They are ignored by default so CI stays green;
//! run them on a machine with the card attached: `cargo test -- --ignored`.

use piv_card::piv;
use piv_card::reader::{self, Session};

#[test]
#[ignore = "needs a PC/SC service and a reader"]
fn reads_piv_application_select_from_a_real_card() {
    let readers = reader::list_readers().expect("PC/SC service is running");
    let name = readers.first().expect("at least one reader is attached");
    let mut session = Session::connect(name).expect("a card is present in the reader");
    let resp = session
        .transmit(&piv::select_piv())
        .expect("SELECT reaches the card");
    assert!(
        resp.is_success(),
        "PIV select failed with status {}",
        resp.status
    );
}

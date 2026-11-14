//! A read-only inventory of what a PIV card shows without a PIN: which of the four certificate slots hold
//! a certificate, the Key History object, and (when asked) the PIN retry counter.
//!
//! Nothing here writes to the card, authenticates, or uses a key. The commands sent are SELECT, GET DATA and,
//! only for [`pin_status`], VERIFY without data.
//!
//! What a card does and does not show:
//!
//! * A certificate slot has three observable states: no such object (`6A82`), an object of zero length
//!   (`53 00`, "created but not used", SP 800-73-5 Part 1 §4.1.1), and an object holding a certificate. An
//!   empty object does **not** say whether a key pair exists in the slot. SP 800-73-5 Part 2 has no command that
//!   reads a public key back (Table 2 lists eight commands; only GENERATE ASYMMETRIC KEY PAIR, §3.3.2, returns
//!   one, at generation), so a key generated without a certificate cannot be seen from here. The report says so
//!   instead of guessing.
//! * "Public key visible" means the slot's certificate is on the card, so the public key can be taken from it.
//!   "Private key usable after the PIN" is a different fact that needs a PIN and a cryptographic operation to
//!   test; this module never does that, and reports it as [`PrivateKeyView::NotProbed`].

use std::fmt;

use piv_model::tag::DATA_WRAPPER;
use piv_model::{AuthRef, DataObject, KeyRef, RetiredSlot, StatusKind, StatusWord};

use crate::apdu::{Command, Transmit, exchange_to_vec};

/// `piv-model`'s view of a status word, which knows the meanings of Table 7.
fn model(sw: crate::apdu::StatusWord) -> StatusWord {
    StatusWord(sw.0)
}
use crate::piv::{self, CommandError, PivError};
use crate::public_key::{KeyAlgorithm, key_algorithm};

/// The four certificate slots with a fixed key reference, in the order the inventory reads them.
///
/// SP 800-73-5 Part 1 Appendix A, Table 8 (the row names carry the key reference).
pub const SLOTS: [DataObject; 4] = [
    DataObject::PivAuthCert,
    DataObject::SignatureCert,
    DataObject::KeyManagementCert,
    DataObject::CardAuthCert,
];

/// What reading one certificate object showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectState {
    /// The object holds a certificate of `certificate_len` DER bytes (after inflating, if gzip).
    Populated {
        /// Length of the DER certificate.
        certificate_len: usize,
        /// The algorithm and size of the key in the certificate's `SubjectPublicKeyInfo`.
        key: KeyAlgorithm,
    },
    /// The object exists with zero length (`53 00`).
    Empty,
    /// `6A82`: the card has no such object.
    NotFound,
    /// `6982`: the object needs a condition (a PIN) that has not been met.
    AccessDenied,
    /// Any other status word.
    Refused(StatusWord),
    /// The object came back but is not a well-formed certificate object.
    Malformed(String),
}

/// Whether the slot's public key can be taken from the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKeyView {
    /// The certificate is on the card, so its public key is readable.
    InCertificate,
    /// No certificate: a public key, if one exists, cannot be read with the commands of SP 800-73-5 Part 2.
    NotReadable,
}

/// Whether the private key was tested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateKeyView {
    /// Not tested. Showing that a private key exists and works needs the PIN and a GENERAL AUTHENTICATE, which
    /// this crate does not send.
    NotProbed,
}

/// One certificate slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotReport {
    /// The key reference the slot's key would have (`9A`, `9C`, `9D` or `9E`).
    pub key_ref: KeyRef,
    /// The certificate object read.
    pub object: DataObject,
    /// What reading it showed.
    pub state: ObjectState,
    /// Whether the public key is visible.
    pub public_key: PublicKeyView,
    /// Whether the private key was tested.
    pub private_key: PrivateKeyView,
}

/// The Key History object (SP 800-73-5 Part 1 §3.3.3, Table 20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryReport {
    /// `6A82`: the card has no Key History object. Allowed: the object "MAY be present even if no such keys
    /// are present" and "SHALL be present" only if retired keys exist (§3.3.3).
    NotFound,
    /// The object exists with zero length (`53 00`, "created but not used", Part 1 §4.1.1): it records no
    /// retired keys. A real card answered this way.
    Empty,
    /// The object, decoded.
    Present {
        /// `keysWithOnCardCerts`, tag `C1`.
        with_on_card_certs: u8,
        /// `keysWithOffCardCerts`, tag `C2`.
        with_off_card_certs: u8,
        /// `offCardCertURL`, tag `F3`, when present.
        off_card_cert_url: Option<String>,
    },
    /// The object could not be read or decoded.
    Unreadable(String),
}

impl HistoryReport {
    /// The retired key references whose certificates are on the card: the lowest-numbered references, starting
    /// at `82` (SP 800-73-5 Part 1 §3.3.3).
    #[must_use]
    pub fn on_card_key_refs(&self) -> Vec<KeyRef> {
        match self {
            Self::Present {
                with_on_card_certs, ..
            } => (1..=*with_on_card_certs)
                .filter_map(RetiredSlot::new)
                .map(RetiredSlot::key_ref)
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The retired key references whose certificates are not on the card: the highest-numbered references,
    /// counting down from `95` (SP 800-73-5 Part 1 §3.3.3).
    #[must_use]
    pub fn off_card_key_refs(&self) -> Vec<KeyRef> {
        match self {
            Self::Present {
                with_off_card_certs,
                ..
            } => (0..*with_off_card_certs)
                .filter_map(|i| 20u8.checked_sub(i).and_then(RetiredSlot::new))
                .map(RetiredSlot::key_ref)
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// The result of [`inventory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    /// The four certificate slots, 9A, 9C, 9D, 9E.
    pub slots: Vec<SlotReport>,
    /// The Key History object.
    pub history: HistoryReport,
}

/// Why an inventory could not be taken at all.
#[derive(Debug)]
pub enum InventoryError<E> {
    /// SELECT of the PIV application was refused with this status (`6A82` is "application not found": not a
    /// PIV card, or a reader such as the Microsoft Virtual Smart Card that holds none).
    NoPivApplication(StatusWord),
    /// The transport or the exchange failed.
    Transport(CommandError<E>),
}

impl<E: fmt::Display> fmt::Display for InventoryError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPivApplication(sw) => {
                write!(
                    f,
                    "SELECT of the PIV application was refused ({:04X})",
                    sw.0
                )
            }
            Self::Transport(e) => e.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for InventoryError<E> {}

/// Selects the PIV application and reads the four certificate objects and the Key History object.
///
/// Sends SELECT and five GET DATA commands, in that order. A refusal of one object is recorded in its report and
/// does not stop the rest.
///
/// # Errors
///
/// [`InventoryError::NoPivApplication`] when SELECT is refused; [`InventoryError::Transport`] when a command
/// cannot be exchanged.
pub fn inventory<T: Transmit>(transport: &mut T) -> Result<Inventory, InventoryError<T::Error>> {
    match piv::select(transport) {
        Ok(_) => {}
        Err(CommandError::Status(sw)) => {
            return Err(InventoryError::NoPivApplication(model(sw)));
        }
        Err(e) => return Err(InventoryError::Transport(e)),
    }
    let mut slots = Vec::with_capacity(SLOTS.len());
    for object in SLOTS {
        let state = read_slot(transport, object)?;
        let public_key = match state {
            ObjectState::Populated { .. } => PublicKeyView::InCertificate,
            _ => PublicKeyView::NotReadable,
        };
        let Some(key_ref) = object.certificate_slot() else {
            continue;
        };
        slots.push(SlotReport {
            key_ref,
            object,
            state,
            public_key,
            private_key: PrivateKeyView::NotProbed,
        });
    }
    let history = read_history(transport)?;
    Ok(Inventory { slots, history })
}

fn read_slot<T: Transmit>(
    transport: &mut T,
    object: DataObject,
) -> Result<ObjectState, InventoryError<T::Error>> {
    match piv::read_object(transport, object) {
        Ok(bytes) => Ok(match piv::parse_certificate_object(&bytes) {
            Ok(Some(der)) => ObjectState::Populated {
                certificate_len: der.len(),
                key: key_algorithm(&der),
            },
            Ok(None) => ObjectState::Empty,
            Err(e) => ObjectState::Malformed(e.to_string()),
        }),
        Err(CommandError::Status(sw)) => Ok(match model(sw).kind() {
            StatusKind::NotFound => ObjectState::NotFound,
            StatusKind::SecurityStatusNotSatisfied => ObjectState::AccessDenied,
            _ => ObjectState::Refused(model(sw)),
        }),
        Err(e) => Err(InventoryError::Transport(e)),
    }
}

fn read_history<T: Transmit>(transport: &mut T) -> Result<HistoryReport, InventoryError<T::Error>> {
    match piv::read_object(transport, DataObject::KeyHistory) {
        Ok(bytes) => Ok(parse_history(&bytes)),
        Err(CommandError::Status(sw)) if model(sw).kind() == StatusKind::NotFound => {
            Ok(HistoryReport::NotFound)
        }
        Err(CommandError::Status(sw)) => Ok(HistoryReport::Unreadable(format!(
            "GET DATA refused with {:04X}",
            model(sw).0
        ))),
        Err(e) => Err(InventoryError::Transport(e)),
    }
}

/// Decodes a Key History object: `53 { C1 01 n, C2 01 m, [F3 url], FE 00 }`.
///
/// SP 800-73-5 Part 1 §3.3.3 and Table 20 (tags `C1`, `C2`, `F3`, `FE`; the counts are one-byte unsigned
/// integers).
#[must_use]
pub fn parse_history(object: &[u8]) -> HistoryReport {
    if object == piv_model::EMPTY_DATA_OBJECT {
        return HistoryReport::Empty;
    }
    match try_parse_history(object) {
        Ok(report) => report,
        Err(why) => {
            HistoryReport::Unreadable(format!("{why}; object bytes {}", hex_prefix(object)))
        }
    }
}

/// The first 48 bytes of `bytes` as hex, for a diagnostic.
fn hex_prefix(bytes: &[u8]) -> String {
    let shown: Vec<String> = bytes.iter().take(48).map(|b| format!("{b:02X}")).collect();
    let more = if bytes.len() > 48 { " ..." } else { "" };
    format!("{}{more}", shown.join(" "))
}

/// Tag of `keysWithOnCardCerts`. SP 800-73-5 Part 1 Table 20.
const TAG_ON_CARD: u8 = 0xC1;
/// Tag of `keysWithOffCardCerts`. SP 800-73-5 Part 1 Table 20.
const TAG_OFF_CARD: u8 = 0xC2;
/// Tag of `offCardCertURL`. SP 800-73-5 Part 1 Table 20.
const TAG_URL: u8 = 0xF3;

fn try_parse_history(object: &[u8]) -> Result<HistoryReport, PivError> {
    let outer = piv::tlvs(object)?;
    let [(DATA_WRAPPER, inner)] = outer.as_slice() else {
        return Err(PivError::Tlv("expected one tag 53 wrapper"));
    };
    let fields = piv::tlvs(inner)?;
    let count = |tag: u8| -> Result<u8, PivError> {
        match fields.iter().find(|(t, _)| *t == tag) {
            Some((_, [n])) => Ok(*n),
            Some(_) => Err(PivError::Tlv("a key count is not one byte")),
            None => Err(PivError::Tlv("a mandatory key count is missing")),
        }
    };
    let with_on_card_certs = count(TAG_ON_CARD)?;
    let with_off_card_certs = count(TAG_OFF_CARD)?;
    let off_card_cert_url = fields
        .iter()
        .find(|(t, _)| *t == TAG_URL)
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
    Ok(HistoryReport::Present {
        with_on_card_certs,
        with_off_card_certs,
        off_card_cert_url,
    })
}

/// What VERIFY without data said about the PIV Card Application PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinStatus {
    /// `9000`: no verification is needed, or the PIN is already verified in this session.
    Verified,
    /// `63 Cx`: not verified, `x` further tries allowed.
    RetriesLeft(u8),
    /// `69 83`: the PIN is blocked.
    Blocked,
    /// Any other status word, including `63 00`, which carries no count.
    Other(StatusWord),
}

/// Asks the card for the retry counter of the PIV Card Application PIN without presenting a PIN.
///
/// Sends VERIFY with P1 `00`, P2 `80` and no data. SP 800-73-5 Part 2 §3.2.1: with P1 `00` and no command data
/// the command CAN be used to retrieve `63 CX` (retries left) or `90 00` (no verification needed). The text does
/// not say outright that no try is consumed; that is an inference, and one real card answered `63 CA`. The caller
/// should treat it as unverified for a given card. This is the PIN, not the 9B administration key: nothing in this
/// crate authenticates with 9B.
///
/// # Errors
///
/// The exchange's error, when the command cannot be carried.
pub fn pin_status<T: Transmit>(
    transport: &mut T,
) -> Result<PinStatus, apdu_exchange::Error<T::Error>> {
    let command = Command::new(
        piv_model::header::CLA_PLAIN,
        piv_model::header::INS_VERIFY,
        0x00,
        AuthRef::PIN.value(),
    );
    let reply = exchange_to_vec(transport, &command)?;
    let sw = model(reply.status);
    Ok(match sw.kind() {
        StatusKind::Success => PinStatus::Verified,
        StatusKind::RetriesLeft(n) => PinStatus::RetriesLeft(n),
        StatusKind::AuthenticationMethodBlocked => PinStatus::Blocked,
        _ => PinStatus::Other(sw),
    })
}

impl fmt::Display for Inventory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for slot in &self.slots {
            write!(
                f,
                "{:02X} {:<44} ",
                slot.key_ref.value(),
                slot.object.name()
            )?;
            match &slot.state {
                ObjectState::Populated {
                    certificate_len,
                    key,
                } => writeln!(
                    f,
                    "certificate present ({certificate_len} bytes); public key visible: {key}"
                )?,
                ObjectState::Empty => writeln!(
                    f,
                    "object empty; cannot tell whether a key pair exists (a key without a certificate cannot be seen)"
                )?,
                ObjectState::NotFound => {
                    writeln!(f, "no such object; cannot tell whether a key pair exists")?;
                }
                ObjectState::AccessDenied => {
                    writeln!(f, "needs a PIN to read; not presented")?;
                }
                ObjectState::Refused(sw) => writeln!(f, "refused with {:04X}", sw.0)?,
                ObjectState::Malformed(why) => writeln!(f, "unreadable object: {why}")?,
            }
        }
        writeln!(
            f,
            "private keys: not tested (needs the PIN and a key operation)"
        )?;
        match &self.history {
            HistoryReport::NotFound => writeln!(f, "Key History: none"),
            HistoryReport::Empty => {
                writeln!(f, "Key History: object empty (records no retired keys)")
            }
            HistoryReport::Unreadable(why) => writeln!(f, "Key History: unreadable ({why})"),
            HistoryReport::Present {
                with_on_card_certs,
                with_off_card_certs,
                off_card_cert_url,
            } => {
                write!(
                    f,
                    "Key History: {with_on_card_certs} retired key(s) with certificate on card, {with_off_card_certs} with certificate off card"
                )?;
                if let Some(url) = off_card_cert_url {
                    write!(f, ", certificates at {url}")?;
                }
                writeln!(f)
            }
        }
    }
}

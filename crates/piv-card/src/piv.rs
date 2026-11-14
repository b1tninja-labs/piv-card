//! PIV (NIST SP 800-73) application: the select command, GET DATA for the certificate objects,
//! and decoding of the certificate container, including the gzip-compressed form.
//!
//! The AID, the object tags and the `CertInfo` byte come from the `piv-model` crate, which cites
//! SP 800-73-5 for each. The BER-TLV walk and the gzip inflation stay here: `piv-model` has no TLV
//! codec.

use std::fmt;
use std::io::Read;

use flate2::read::GzDecoder;
use piv_model::header::{
    CLA_PLAIN, DATA_P1, DATA_P2, INS_GET_DATA, INS_SELECT, SELECT_P1, SELECT_P2,
};
use piv_model::tag::{CERT, CERT_INFO, DATA_WRAPPER, TAG_LIST};
use piv_model::{CertInfo, CertInfoError, DataObject, EMPTY_DATA_OBJECT};

use crate::apdu::{Command, StatusWord, Transmit, exchange_to_vec};

pub use piv_model::PIV_AID;

/// The Le that SELECT and GET DATA send: wire value `00`, which `apdu-core` writes for 256.
///
/// SP 800-73-5 Part 2 §3.1.1 and §3.1.2 (Le `00`).
const LE_ALL: u32 = 256;

/// The PIV Authentication certificate object (slot 9A), tag `5FC105`.
pub const OBJ_PIV_AUTH: DataObject = DataObject::PivAuthCert;
/// The Digital Signature certificate object (slot 9C), tag `5FC10A`.
pub const OBJ_SIGNATURE: DataObject = DataObject::SignatureCert;
/// The Key Management certificate object (slot 9D), tag `5FC10B`.
pub const OBJ_KEY_MANAGEMENT: DataObject = DataObject::KeyManagementCert;
/// The Card Authentication certificate object (slot 9E), tag `5FC101`.
pub const OBJ_CARD_AUTH: DataObject = DataObject::CardAuthCert;

/// Errors while decoding a PIV certificate object.
#[derive(Debug)]
pub enum PivError {
    /// The object is not well-formed BER-TLV, or a required tag is missing.
    Tlv(&'static str),
    /// The certificate is marked gzip-compressed but could not be inflated.
    Decompress(std::io::Error),
    /// The `CertInfo` value (tag `71`) is not `00` or `01`: a reserved bit is set, or it is not one
    /// byte long. It is not read as "uncompressed".
    CertInfo(CertInfoError),
    /// The object is not the zero-length `53 00` and holds no certificate (tag `70`).
    MissingCertificate,
}

impl fmt::Display for PivError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tlv(what) => write!(f, "malformed PIV object: {what}"),
            Self::Decompress(e) => write!(f, "gzip inflate of PIV certificate failed: {e}"),
            Self::CertInfo(CertInfoError::ReservedBitsSet(b)) => {
                write!(
                    f,
                    "CertInfo {b:#04X} has a reserved bit set; only 00 and 01 are defined"
                )
            }
            Self::CertInfo(CertInfoError::WrongLength(n)) => {
                write!(f, "CertInfo is {n} bytes long; it must be one byte")
            }
            Self::MissingCertificate => {
                write!(
                    f,
                    "certificate object holds no tag 70 and is not the empty 53 00"
                )
            }
        }
    }
}

impl std::error::Error for PivError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decompress(e) => Some(e),
            _ => None,
        }
    }
}

/// Why a command sent with [`select`] or [`read_object`] did not return its data.
#[derive(Debug)]
pub enum CommandError<E> {
    /// The exchange failed: the transport, the framing or a bound. See [`apdu_exchange::Error`].
    Exchange(apdu_exchange::Error<E>),
    /// The card answered with a status other than `9000`; `6A82` is "not found" for both SELECT
    /// and GET DATA (SP 800-73-5 Part 2 §3.1.1 and §3.1.2).
    Status(StatusWord),
}

impl<E: fmt::Display> fmt::Display for CommandError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exchange(e) => write!(f, "{e}"),
            Self::Status(sw) => write!(f, "the card answered {sw}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for CommandError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Exchange(e) => Some(e),
            Self::Status(_) => None,
        }
    }
}

/// The SELECT command that opens the PIV application.
///
/// `00 A4 04 00 0B <AID> 00`: SP 800-73-5 Part 2 §3.1.1, with the AID of Part 1 §2.2.
#[must_use]
pub fn select_piv() -> Command<'static> {
    Command::new(CLA_PLAIN, INS_SELECT, SELECT_P1, SELECT_P2)
        .with_data(&PIV_AID)
        .with_le(LE_ALL)
}

/// A GET DATA command for one PIV object. It owns the tag list its command borrows.
///
/// Build it with [`get_data`], then take the command with [`GetData::command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetData {
    /// `5C L tag`: the tag list, at most 2 + 3 bytes.
    tag_list: [u8; 5],
    len: usize,
}

impl GetData {
    /// The command: `00 CB 3F FF Lc 5C L <tag> 00`.
    ///
    /// SP 800-73-5 Part 2 §3.1.2 (command syntax and Table 6, tag `5C`).
    #[must_use]
    pub fn command(&self) -> Command<'_> {
        Command::new(CLA_PLAIN, INS_GET_DATA, DATA_P1, DATA_P2)
            .with_data(&self.tag_list[..self.len])
            .with_le(LE_ALL)
    }
}

/// The GET DATA command for a PIV object, with its tag wrapped in tag `5C`.
#[must_use]
pub fn get_data(object: DataObject) -> GetData {
    let tag = object.tag();
    let tag = tag.as_bytes();
    let mut tag_list = [0u8; 5];
    tag_list[0] = TAG_LIST;
    // A tag is one to three bytes, so this cannot truncate.
    tag_list[1] = u8::try_from(tag.len()).unwrap_or(u8::MAX);
    tag_list[2..2 + tag.len()].copy_from_slice(tag);
    GetData {
        tag_list,
        len: 2 + tag.len(),
    }
}

/// Selects the PIV application and returns the data of the response (the application property
/// template, not decoded).
///
/// # Errors
///
/// [`CommandError::Exchange`] when the exchange fails and [`CommandError::Status`] for any status
/// other than `9000`.
pub fn select<T: Transmit>(transport: &mut T) -> Result<Vec<u8>, CommandError<T::Error>> {
    let reply = exchange_to_vec(transport, &select_piv()).map_err(CommandError::Exchange)?;
    if reply.is_success() {
        Ok(reply.data)
    } else {
        Err(CommandError::Status(reply.status))
    }
}

/// Reads one PIV data object with GET DATA and returns the object as the card sent it (tag `53`
/// and its value), reassembled from as many response pieces as the card used.
///
/// # Errors
///
/// [`CommandError::Exchange`] when the exchange fails and [`CommandError::Status`] for any status
/// other than `9000`, for example `6A82` for an object that does not exist or `6982` when the
/// object needs a PIN that was not presented.
pub fn read_object<T: Transmit>(
    transport: &mut T,
    object: DataObject,
) -> Result<Vec<u8>, CommandError<T::Error>> {
    let reply =
        exchange_to_vec(transport, &get_data(object).command()).map_err(CommandError::Exchange)?;
    if reply.is_success() {
        Ok(reply.data)
    } else {
        Err(CommandError::Status(reply.status))
    }
}

/// Reads one BER length at `pos`, returning the length and the position of the value.
fn read_length(bytes: &[u8], pos: usize) -> Result<(usize, usize), PivError> {
    let first = *bytes.get(pos).ok_or(PivError::Tlv("truncated length"))?;
    if first < 0x80 {
        return Ok((usize::from(first), pos + 1));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 4 {
        return Err(PivError::Tlv("unsupported length form"));
    }
    let digits = bytes
        .get(pos + 1..pos + 1 + count)
        .ok_or(PivError::Tlv("truncated length"))?;
    let len = digits
        .iter()
        .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
    Ok((len, pos + 1 + count))
}

/// Walks the TLVs inside `bytes`, returning each `(tag, value)` pair in order.
pub(crate) fn tlvs(bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, PivError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let tag = bytes[pos];
        let (len, start) = read_length(bytes, pos + 1)?;
        let value = bytes
            .get(start..start + len)
            .ok_or(PivError::Tlv("value runs past the object"))?;
        out.push((tag, value));
        pos = start + len;
    }
    Ok(out)
}

/// Decodes the certificate held in a PIV certificate object (tag `53`).
///
/// Returns `Ok(None)` for the zero-length object `53 00`, which is how a card reports a data
/// object that exists but holds no value. The standard states that only for the pre-issuance case
/// (SP 800-73-5 Part 1 §4.1.1: objects "created but not used SHALL be set to zero-length value");
/// reading it as "an unpopulated slot" after issuance is this crate's interpretation. Empty input
/// (no bytes at all) also returns `Ok(None)`; that has no source either and is kept only because
/// callers of the earlier version relied on it.
///
/// The `CertInfo` byte (tag `71`) must be `00` (uncompressed) or `01` (gzip): SP 800-73-5 Part 1
/// Appendix A. When it is `01` the certificate (tag `70`) is inflated before it is returned, so
/// the result is always DER. An object with no `CertInfo` is read as uncompressed; the standard
/// lists `CertInfo` as a fixed one-byte element, so that is lenient, and is unchanged here.
///
/// # Errors
///
/// [`PivError::Tlv`] when the object is malformed, [`PivError::CertInfo`] for a `CertInfo` other
/// than `00` or `01`, [`PivError::MissingCertificate`] for an object that is not `53 00` and has
/// no tag `70`, and [`PivError::Decompress`] when a compressed certificate does not inflate.
pub fn parse_certificate_object(object: &[u8]) -> Result<Option<Vec<u8>>, PivError> {
    if object.is_empty() || object == EMPTY_DATA_OBJECT {
        return Ok(None);
    }
    let outer = tlvs(object)?;
    let [(DATA_WRAPPER, inner)] = outer.as_slice() else {
        return Err(PivError::Tlv("expected one tag 53 wrapper"));
    };
    let fields = tlvs(inner)?;
    let cert = fields
        .iter()
        .find(|(t, _)| *t == CERT)
        .map(|(_, v)| *v)
        .ok_or(PivError::MissingCertificate)?;
    let info = match fields.iter().find(|(t, _)| *t == CERT_INFO) {
        Some((_, v)) => CertInfo::from_value(v).map_err(PivError::CertInfo)?,
        None => CertInfo::UNCOMPRESSED,
    };
    if !info.is_gzip() {
        return Ok(Some(cert.to_vec()));
    }
    let mut der = Vec::new();
    GzDecoder::new(cert)
        .read_to_end(&mut der)
        .map_err(PivError::Decompress)?;
    Ok(Some(der))
}

//! PC/SC access: enumerate readers, connect to a card, and exchange APDUs with it.
//!
//! Every command goes through `apdu-exchange`, so a response longer than one transmit is
//! reassembled with GET RESPONSE instead of being cut at 256 bytes.

use std::ffi::CString;
use std::fmt;

use apdu_exchange::Capabilities;
use apdu_exchange::pcsc;

use crate::apdu::{ApduError, Command, Reply, Transmit, exchange_to_vec};

/// What this crate tells `apdu-exchange` about a card handle: `apdu_exchange::pcsc`'s short APDUs,
/// with the host resolving `61xx` and `6Cxx`.
pub const PCSC_CAPABILITIES: Capabilities = pcsc::CAPABILITIES;

/// Errors from talking to a reader or card.
#[derive(Debug)]
pub enum Error {
    /// The PC/SC service returned an error (no service, no reader, no card, and so on).
    Pcsc(pcsc::Error),
    /// A reader name contained an interior NUL byte and cannot be passed to PC/SC.
    BadReaderName,
    /// A command could not be encoded or a response could not be split into data and status.
    Apdu(ApduError),
    /// The exchange stopped on a bound or a size limit rather than on the transport or the
    /// framing: see [`apdu_exchange::Error`].
    Exchange(apdu_exchange::Error<pcsc::Error>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pcsc(e) => write!(f, "PC/SC error: {e}"),
            Self::BadReaderName => write!(f, "reader name contains a NUL byte"),
            Self::Apdu(e) => write!(f, "{e}"),
            Self::Exchange(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pcsc(e) => Some(e),
            Self::Apdu(e) => Some(e),
            Self::Exchange(e) => Some(e),
            Self::BadReaderName => None,
        }
    }
}

impl From<pcsc::Error> for Error {
    fn from(e: pcsc::Error) -> Self {
        Self::Pcsc(e)
    }
}

impl From<ApduError> for Error {
    fn from(e: ApduError) -> Self {
        Self::Apdu(e)
    }
}

impl From<apdu_exchange::Error<pcsc::Error>> for Error {
    fn from(e: apdu_exchange::Error<pcsc::Error>) -> Self {
        match e {
            apdu_exchange::Error::Transport(e) => Self::Pcsc(e),
            apdu_exchange::Error::Apdu(e) => Self::Apdu(e),
            other => Self::Exchange(other),
        }
    }
}

/// Lists the names of the readers the PC/SC service currently knows about.
///
/// # Errors
///
/// Returns [`Error::Pcsc`] when the PC/SC service is not running or refuses the request.
pub fn list_readers() -> Result<Vec<String>, Error> {
    Ok(pcsc::list_readers()?
        .iter()
        .map(|name| name.to_string_lossy().into_owned())
        .collect())
}

/// A PC/SC card handle as an `apdu-exchange` transport: one `SCardTransmit` per call, nothing more.
///
/// It does not chain, send GET RESPONSE or look at the status word; `apdu-exchange` does. Get one
/// from [`Session::transport`], and hand it to [`crate::piv::select`] or [`crate::piv::read_object`].
pub struct PcscTransport<'a> {
    card: &'a mut pcsc::Card,
}

impl Transmit for PcscTransport<'_> {
    type Error = pcsc::Error;

    fn capabilities(&self) -> Capabilities {
        PCSC_CAPABILITIES
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, pcsc::Error> {
        self.card.transmit(command, response)
    }
}

/// An open connection to a card in one reader.
pub struct Session {
    card: pcsc::Card,
}

impl Session {
    /// Connects to the card in `reader`, sharing it with other applications.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BadReaderName`] for a name with a NUL byte, and [`Error::Pcsc`] when no
    /// card is present or the connection fails.
    pub fn connect(reader: &str) -> Result<Self, Error> {
        let name = CString::new(reader).map_err(|_| Error::BadReaderName)?;
        let card = pcsc::Card::connect(&name)?;
        Ok(Self { card })
    }

    /// The card handle as a [`Transmit`] transport, for the generic functions in [`crate::piv`].
    #[must_use]
    pub fn transport(&mut self) -> PcscTransport<'_> {
        PcscTransport {
            card: &mut self.card,
        }
    }

    /// Sends one command and returns the complete response, with GET RESPONSE followed and a
    /// wrong Le (`6Cxx`) resent once. See [`exchange_to_vec`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Pcsc`] when a transmit fails, [`Error::Apdu`] when the command cannot be
    /// encoded or a response is too short to carry a status word, and [`Error::Exchange`] for a
    /// bound of the exchange (for example too many GET RESPONSE commands).
    pub fn transmit(&mut self, command: &Command<'_>) -> Result<Reply, Error> {
        Ok(exchange_to_vec(&mut self.transport(), command)?)
    }
}

//! PC/SC access: enumerate readers, connect to a card, and exchange APDUs with it.
//!
//! Every command goes through `apdu-exchange`, so a response longer than one transmit is
//! reassembled with GET RESPONSE instead of being cut at 256 bytes.

use std::ffi::CString;
use std::fmt;

use apdu_exchange::Capabilities;

use crate::apdu::{ApduError, Command, Reply, Transmit, exchange_to_vec};

/// What this crate tells `apdu-exchange` about a PC/SC card handle.
///
/// * `max_command` and `max_response` are 264, `pcsc::MAX_BUFFER_SIZE`, which the `pcsc` 2.9.0
///   source (`src/lib.rs`) documents as the "maximum amount of bytes in a short APDU command or
///   response"; it is `ffi::MAX_BUFFER_SIZE` of `pcsc-sys` 1.3.0 (`src/lib.rs`, 264 there). A short
///   command is at most 261 bytes and a short response at most 258, so the limits are never the
///   binding ones; they are the library's, not the card's. Whether the 264 is derived from the
///   PC/SC specification is not known: the specification is not in the corpus.
/// * `extended` is false. `pcsc` also has `MAX_BUFFER_SIZE_EXTENDED`, but whether a given reader
///   and card take extended-length APDUs is not visible here, and PIV objects are read with GET
///   RESPONSE, which needs only short APDUs.
/// * `reader_resolves` is false: an ASSUMPTION. PC/SC does not tell the application whether the
///   reader's driver already sent GET RESPONSE or resent after `6Cxx` (the exchange level of
///   CCID 1.1 §5.1 `dwFeatures` is not exposed through PC/SC; the PC/SC specification itself was
///   not read). With the host resolving, a reader that already resolved it answers `9000`, the
///   exchange sees no `61xx` or `6Cxx`, and nothing extra is sent. If a reader hides a `61xx`
///   from the driver and the host also sends GET RESPONSE, the card would answer an error status;
///   that case has not been observed: no trace of one is kept, and the one real card read did not show it.
pub const PCSC_CAPABILITIES: Capabilities = Capabilities::SHORT_APDU
    .with_max_command(pcsc::MAX_BUFFER_SIZE)
    .with_max_response(pcsc::MAX_BUFFER_SIZE)
    .with_reader_resolves(false);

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
    let ctx = pcsc::Context::establish(pcsc::Scope::User)?;
    let len = ctx.list_readers_len()?;
    let mut buf = vec![0u8; len];
    let names = ctx.list_readers(&mut buf)?;
    Ok(names.map(|n| n.to_string_lossy().into_owned()).collect())
}

/// A PC/SC card handle as an `apdu-exchange` transport: one `SCardTransmit` per call, nothing more.
///
/// It does not chain, send GET RESPONSE or look at the status word; `apdu-exchange` does. Get one
/// from [`Session::transport`], and hand it to [`crate::piv::select`] or [`crate::piv::read_object`].
pub struct PcscTransport<'a> {
    card: &'a pcsc::Card,
}

impl Transmit for PcscTransport<'_> {
    type Error = pcsc::Error;

    fn capabilities(&self) -> Capabilities {
        PCSC_CAPABILITIES
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, pcsc::Error> {
        // `pcsc` returns a slice of `response` holding the response APDU.
        Ok(self.card.transmit(command, response)?.len())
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
        let ctx = pcsc::Context::establish(pcsc::Scope::User)?;
        let card = ctx.connect(&name, pcsc::ShareMode::Shared, pcsc::Protocols::ANY)?;
        Ok(Self { card })
    }

    /// The card handle as a [`Transmit`] transport, for the generic functions in [`crate::piv`].
    #[must_use]
    pub fn transport(&self) -> PcscTransport<'_> {
        PcscTransport { card: &self.card }
    }

    /// Sends one command and returns the complete response, with GET RESPONSE followed and a
    /// wrong Le (`6Cxx`) resent once. See [`exchange_to_vec`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Pcsc`] when a transmit fails, [`Error::Apdu`] when the command cannot be
    /// encoded or a response is too short to carry a status word, and [`Error::Exchange`] for a
    /// bound of the exchange (for example too many GET RESPONSE commands).
    pub fn transmit(&self, command: &Command<'_>) -> Result<Reply, Error> {
        Ok(exchange_to_vec(&mut self.transport(), command)?)
    }
}

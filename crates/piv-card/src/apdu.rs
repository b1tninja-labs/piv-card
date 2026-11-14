//! APDU framing, taken from `apdu-core`, and the one function that runs a command over a
//! [`Transmit`] and returns an owned reply.
//!
//! The command and response types, the status word and the framing error are `apdu-core`'s,
//! re-exported here under the names this crate has always used. This module no longer encodes
//! or parses anything itself.

use apdu_exchange::{Buffers, Policy, exchange};

pub use apdu_core::Error as ApduError;
pub use apdu_core::{Command, Form, Response, StatusWord};
pub use apdu_exchange::Transmit;

/// The largest response data this crate collects for one command: 65,536 bytes.
///
/// `apdu-exchange`'s default of 256 GET RESPONSE commands carries 65,536 bytes of data in 256-byte
/// pieces, and an extended-length Le is at most 65,536 (`apdu-core` `EXTENDED_MAX_LE`). The bound is
/// this crate's choice, not the standard's: a PIV certificate object is about 1,856 bytes
/// (SP 800-73-5 Part 1 Appendix A, Tables 11 and 16 to 18, "recommended 1856 bytes, may be larger").
pub const MAX_RESPONSE_DATA: usize = 65_536;

/// A complete response: the data of every response piece, in order, and the final status word.
///
/// This is the owned form of [`Response`], which borrows from a caller buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The response data, without the status bytes.
    pub data: Vec<u8>,
    /// The final status word.
    pub status: StatusWord,
}

impl Reply {
    /// True when the status word is `9000`.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }
}

/// Sends `command` over `transport` with the default [`Policy`] and returns the whole response.
///
/// The exchange follows `61xx` with GET RESPONSE and resends once after `6Cxx`, so a response of
/// more than 256 bytes is reassembled. A status other than `9000` is returned in the [`Reply`], not
/// as an error.
///
/// The default policy is for a transport whose reader does NOT resolve `61xx` and `6Cxx`; see
/// [`Capabilities::reader_resolves`](apdu_exchange::Capabilities::reader_resolves). A command with
/// side effects should not go through this function, because `6Cxx` makes the exchange send the
/// command a second time. SELECT and GET DATA, the only commands this crate sends, are reads.
///
/// # Errors
///
/// Returns the [`apdu_exchange::Error`] of the exchange, with the transport's own error inside.
pub fn exchange_to_vec<T: Transmit>(
    transport: &mut T,
    command: &Command<'_>,
) -> Result<Reply, apdu_exchange::Error<T::Error>> {
    let caps = transport.capabilities();
    let mut tx = vec![0u8; caps.max_command];
    let mut rx = vec![0u8; caps.max_response];
    let mut out = vec![0u8; MAX_RESPONSE_DATA];
    let response = exchange(
        transport,
        command,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )?;
    Ok(Reply {
        data: response.data.to_vec(),
        status: response.status,
    })
}

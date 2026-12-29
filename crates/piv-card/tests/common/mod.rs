//! Helpers shared by the integration tests: a scripted transport and object builders.
//!
//! The mock replays a list of `(expected command bytes, canned reply)` steps and PANICS, which
//! fails the test, if the command it receives differs from the expected bytes or if the code under
//! test sends a command the script does not have. [`Mock::done`] fails the test if the code stopped
//! before the script ended. So a test asserts the exact wire traffic, not only the result. The idea
//! is that of `cardkit/crates/apdu-exchange/tests/common/mod.rs`.
//!
//! Nothing here comes from a real card: every byte string is `constructed` unless a comment names
//! a section of SP 800-73-5 Part 2 that shows that command.

#![allow(dead_code)] // each test binary uses a different subset

use apdu_exchange::{Capabilities, Transmit};
use piv_card::reader::PCSC_CAPABILITIES;

/// The transport error the mock injects; the value says which injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MockError(pub u8);

impl std::fmt::Display for MockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "mock transport failure {}", self.0)
    }
}

/// What the scripted card answers.
pub enum Reply {
    /// These response APDU bytes.
    Bytes(Vec<u8>),
    /// The transport fails.
    Fail(MockError),
}

pub struct Mock {
    steps: Vec<(Vec<u8>, Reply)>,
    next: usize,
}

impl Mock {
    pub fn new(steps: Vec<(Vec<u8>, Reply)>) -> Self {
        Self { steps, next: 0 }
    }

    /// How many commands the transport has received.
    pub fn received(&self) -> usize {
        self.next
    }

    /// Fails the test unless every scripted command was sent.
    pub fn done(&self) {
        assert_eq!(
            self.next,
            self.steps.len(),
            "the code stopped after {} of {} scripted commands",
            self.next,
            self.steps.len()
        );
    }
}

impl Transmit for Mock {
    type Error = MockError;

    fn capabilities(&self) -> Capabilities {
        // The capabilities the PC/SC transport reports, so the tests run the exchange under the
        // same limits as the real reader code.
        PCSC_CAPABILITIES
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, MockError> {
        let Some((expected, reply)) = self.steps.get(self.next) else {
            panic!("unexpected command #{}: {}", self.next, hex(command));
        };
        assert_eq!(
            command,
            expected.as_slice(),
            "command #{} differs\n  sent:     {}\n  expected: {}",
            self.next,
            hex(command),
            hex(expected)
        );
        self.next += 1;
        match reply {
            Reply::Bytes(bytes) => {
                assert!(
                    bytes.len() <= response.len(),
                    "scripted reply of {} bytes does not fit the {}-byte buffer",
                    bytes.len(),
                    response.len()
                );
                response[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
            Reply::Fail(e) => Err(*e),
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses `"00 C0 00 00 08"`.
pub fn h(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|t| u8::from_str_radix(t, 16).expect("hex byte"))
        .collect()
}

/// Encodes one BER-TLV with a definite length, using the long form when needed.
pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match value.len() {
        n if n < 0x80 => out.push(u8::try_from(n).expect("below 0x80")),
        n if n <= 0xFF => out.extend_from_slice(&[0x81, u8::try_from(n).expect("below 256")]),
        n => {
            out.push(0x82);
            out.extend_from_slice(
                &u16::try_from(n)
                    .expect("test objects are small")
                    .to_be_bytes(),
            );
        }
    }
    out.extend_from_slice(value);
    out
}

/// Gzip of `data` (RFC 1952 §2.3), with `qcowkit`'s compressor.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
    out.extend(qcowkit::deflate::deflate(data, usize::MAX).expect("no limit"));
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    out.extend((!crc).to_le_bytes());
    out.extend(u32::try_from(data.len()).expect("small").to_le_bytes());
    out
}

/// A certificate object `53 { 70 body, 71 info, FE 00 }` with an arbitrary `CertInfo` value.
pub fn object_with_cert_info(body: &[u8], info: &[u8]) -> Vec<u8> {
    let mut inner = tlv(0x70, body);
    inner.extend(tlv(0x71, info));
    inner.extend([0xFE, 0x00]);
    tlv(0x53, &inner)
}

/// Builds a certificate object as a card returns it: `53 { 70 cert, 71 flag, FE }`, with the
/// certificate gzip-compressed when `compressed`.
pub fn certificate_object(cert: &[u8], compressed: bool) -> Vec<u8> {
    let body = if compressed {
        gzip(cert)
    } else {
        cert.to_vec()
    };
    object_with_cert_info(&body, &[u8::from(compressed)])
}

/// `n` bytes of a linear congruential sequence: constructed, hard to compress, and a dropped,
/// repeated or reordered byte shows.
pub fn noise(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            u8::try_from((x >> 16) & 0xFF).expect("masked to a byte")
        })
        .collect()
}

/// The script of a card that answers `command` with `object` and `9000`, delivered in pieces of
/// at most 256 bytes: every piece but the last ends in `61 xx` (`61 00` while 256 or more bytes
/// remain, else `61` and the count), and the next command is GET RESPONSE `00 C0 00 00 xx` with
/// the previous `xx`.
///
/// Shape: SP 800-73-5 Part 2 Appendix A.4.1 Command 3 and Appendix A.6 Table 25 (`61 00` is
/// followed by `00 C0 00 00 00`). The data is constructed.
pub fn pieces_script(command: Vec<u8>, object: &[u8]) -> Vec<(Vec<u8>, Reply)> {
    let mut steps = Vec::new();
    let mut sent = command;
    let mut pos = 0;
    loop {
        let end = object.len().min(pos + 256);
        let remaining = object.len() - end;
        let sw: [u8; 2] = if remaining == 0 {
            [0x90, 0x00]
        } else if remaining >= 256 {
            [0x61, 0x00]
        } else {
            [0x61, u8::try_from(remaining).expect("below 256")]
        };
        let mut reply = object[pos..end].to_vec();
        reply.extend(sw);
        steps.push((sent.clone(), Reply::Bytes(reply)));
        if remaining == 0 {
            return steps;
        }
        sent = vec![0x00, 0xC0, 0x00, 0x00, sw[1]];
        pos = end;
    }
}

//! One gzip member (RFC 1952 §2.3), for a certificate whose `CertInfo` says it is compressed. The
//! DEFLATE stream is decoded by `qcowkit`.

use std::io::{Error, ErrorKind};

/// The most bytes a member may inflate to. A PIV certificate object is a few kilobytes, and the
/// length comes from the card, so it does not size an allocation unbounded.
const MAX_OUTPUT: usize = 65_536;

/// RFC 1952 §2.3.1: the `FLG` bits.
const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;
const RESERVED: u8 = 0xE0;

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

/// The CRC-32 of RFC 1952 §8: polynomial `edb88320`, reflected, with both complements.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// The little-endian 32-bit value at the start of `bytes`.
fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Drops the zero-terminated string at the start of `rest`.
fn skip_string(rest: &[u8]) -> Result<&[u8], Error> {
    let end = rest.iter().position(|b| *b == 0);
    end.map(|i| &rest[i + 1..])
        .ok_or_else(|| invalid("gzip: unterminated header string"))
}

/// The content of `member`, which must be exactly one gzip member: its last eight bytes are read as
/// the trailer, and both the CRC-32 and the length there are checked.
pub(crate) fn gunzip(member: &[u8]) -> Result<Vec<u8>, Error> {
    let [0x1F, 0x8B, 8, flags, _, _, _, _, _, _, rest @ ..] = member else {
        return Err(invalid("gzip: not a deflate gzip member"));
    };
    if flags & RESERVED != 0 {
        return Err(invalid("gzip: reserved flag set"));
    }
    let mut rest = rest;
    let short = || invalid("gzip: truncated");
    if flags & FEXTRA != 0 {
        let [low, high, tail @ ..] = rest else {
            return Err(short());
        };
        let length = usize::from(u16::from_le_bytes([*low, *high]));
        rest = tail.get(length..).ok_or_else(short)?;
    }
    if flags & FNAME != 0 {
        rest = skip_string(rest)?;
    }
    if flags & FCOMMENT != 0 {
        rest = skip_string(rest)?;
    }
    if flags & FHCRC != 0 {
        let header = &member[..member.len() - rest.len()];
        let [low, high, tail @ ..] = rest else {
            return Err(short());
        };
        if u16::from_le_bytes([*low, *high]) != (crc32(header) & 0xFFFF) as u16 {
            return Err(invalid("gzip: header CRC mismatch"));
        }
        rest = tail;
    }
    let (stream, trailer) = rest.split_at(rest.len().checked_sub(8).ok_or_else(short)?);
    let size = usize::try_from(word(&trailer[4..])).unwrap_or(usize::MAX);
    if size > MAX_OUTPUT {
        return Err(invalid("gzip: content too large"));
    }
    let mut out = vec![0; size];
    qcowkit::inflate::inflate(stream, &mut out)
        .map_err(|_| invalid("gzip: corrupt deflate stream"))?;
    if crc32(&out) != word(trailer) {
        return Err(invalid("gzip: CRC mismatch"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{crc32, gunzip};

    /// `gzip.compress(b"constructed " * 6, compresslevel=9, mtime=0)` from `CPython`: a compressor
    /// that is not ours.
    const MEMBER: [u8; 35] = [
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 206, 207, 43, 46, 41, 42, 77, 46, 73, 77, 81, 72,
        166, 128, 13, 0, 200, 255, 242, 153, 72, 0, 0, 0,
    ];

    #[test]
    fn a_member_from_another_compressor_is_read() {
        assert_eq!(gunzip(&MEMBER).unwrap(), b"constructed ".repeat(6));
    }

    #[test]
    fn each_optional_header_field_is_skipped() {
        let mut member = MEMBER[..10].to_vec();
        member[3] = 0x1E;
        member.extend([2, 0, 0xAA, 0xBB]);
        member.extend(b"name\0comment\0");
        let check = (crc32(&member) & 0xFFFF) as u16;
        member.extend(check.to_le_bytes());
        member.extend(&MEMBER[10..]);
        assert_eq!(gunzip(&member).unwrap(), b"constructed ".repeat(6));
        let at = member.len() - (MEMBER.len() - 10) - 1;
        member[at] ^= 1;
        assert!(gunzip(&member).is_err(), "header CRC");
    }

    #[test]
    fn a_damaged_member_is_refused() {
        for (at, what) in [(0, "magic"), (2, "method"), (27, "CRC"), (31, "length")] {
            let mut member = MEMBER;
            member[at] ^= 1;
            assert!(gunzip(&member).is_err(), "{what}");
        }
        let mut reserved = MEMBER;
        reserved[3] = 0x20;
        assert!(gunzip(&reserved).is_err(), "reserved flag");
        let mut huge = MEMBER;
        huge[33] = 1;
        assert!(gunzip(&huge).is_err(), "length over the bound");
        for end in 0..MEMBER.len() {
            assert!(gunzip(&MEMBER[..end]).is_err(), "cut at {end}");
        }
    }
}

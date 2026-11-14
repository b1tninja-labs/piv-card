//! The public-key algorithm and size of a certificate, read from its `SubjectPublicKeyInfo`.
//!
//! The certificate is parsed with `berkit` in DER mode, down the path `Certificate`, `tbsCertificate`,
//! `subjectPublicKeyInfo` (RFC 5280 §4.1), then `algorithm` and `subjectPublicKey`. Only what can be sourced
//! is named: RSA (`rsaEncryption`, RFC 8017 Appendix A.1) with the modulus length read from the key, and
//! `id-ecPublicKey` (RFC 5480 §2.1.1) on the three NIST curves of RFC 5480 §2.1.1.1 that this module knows. Any
//! other algorithm or curve is reported with its dotted OID and never guessed at. A certificate that does not
//! parse is reported as unreadable with the error class; nothing from it is trusted.

use std::fmt;

use berkit::bitstring::BitString;
use berkit::integer;
use berkit::oid::ObjectIdentifier;
use berkit::tag::Class;
use berkit::tlv::{Limits, Tlv};
use berkit::{Error, Mode};

/// The contents octets of `rsaEncryption`, 1.2.840.113549.1.1.1.
///
/// RFC 8017 Appendix A.1: `rsaEncryption OBJECT IDENTIFIER ::= { pkcs-1 1 }`, where `pkcs-1` is
/// `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) 1 }`, whose DER the RFC prints as
/// `06 08 2A 86 48 86 F7 0D 01 01`.
pub const OID_RSA_ENCRYPTION: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

/// The contents octets of `id-ecPublicKey`, 1.2.840.10045.2.1.
///
/// RFC 5480 §2.1.1: `{ iso(1) member-body(2) us(840) ansi-X9-62(10045) keyType(2) 1 }`.
pub const OID_EC_PUBLIC_KEY: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// The contents octets of `secp256r1` (NIST P-256), 1.2.840.10045.3.1.7.
///
/// RFC 5480 §2.1.1.1: `{ iso(1) member-body(2) us(840) ansi-X9-62(10045) curves(3) prime(1) 7 }`, and the
/// same section's note that FIPS 186-3 calls `secp256r1` P-256.
pub const OID_SECP256R1: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// The contents octets of `secp384r1` (NIST P-384), 1.3.132.0.34.
///
/// RFC 5480 §2.1.1.1: `{ iso(1) identified-organization(3) certicom(132) curve(0) 34 }`, and the note that
/// FIPS 186-3 calls `secp384r1` P-384.
pub const OID_SECP384R1: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x22];

/// The contents octets of `secp521r1` (NIST P-521), 1.3.132.0.35.
///
/// RFC 5480 §2.1.1.1: `{ iso(1) identified-organization(3) certicom(132) curve(0) 35 }`, and the note that
/// FIPS 186-3 calls `secp521r1` P-521. SP 800-78-5 Table 9 lists P-256 and P-384 only for a PIV card; P-521
/// is named because a certificate can still carry it.
pub const OID_SECP521R1: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x23];

/// A NIST curve named by `namedCurve`. RFC 5480 §2.1.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// `secp256r1`, P-256.
    P256,
    /// `secp384r1`, P-384.
    P384,
    /// `secp521r1`, P-521.
    P521,
}

impl Curve {
    fn from_oid(contents: &[u8]) -> Option<Self> {
        if contents == OID_SECP256R1 {
            Some(Self::P256)
        } else if contents == OID_SECP384R1 {
            Some(Self::P384)
        } else if contents == OID_SECP521R1 {
            Some(Self::P521)
        } else {
            None
        }
    }

    /// The NIST name, as RFC 5480 §2.1.1.1 gives it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }
}

/// What a certificate's `SubjectPublicKeyInfo` says its key is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// `rsaEncryption`, with a modulus of this many bits (leading zero bits and the INTEGER sign octet are
    /// not counted).
    Rsa {
        /// The bit length of the modulus.
        modulus_bits: usize,
    },
    /// `id-ecPublicKey` on a known named curve.
    Ec {
        /// The curve.
        curve: Curve,
    },
    /// An algorithm or curve this module cannot name; the dotted OID is what the certificate carries.
    Unrecognised {
        /// What kind of OID it was: `"algorithm"` or `"curve"`.
        what: &'static str,
        /// The OID in dotted form.
        oid: String,
    },
    /// The algorithm is one this module knows, but its `AlgorithmIdentifier` parameters are not what the
    /// defining RFC requires: `rsaEncryption` without a NULL (RFC 8017 Appendix A.1, "SHALL"), or
    /// `id-ecPublicKey` without a `namedCurve` OBJECT IDENTIFIER (RFC 5480 §2.1.1, "MUST always be present",
    /// `implicitCurve` and `specifiedCurve` "MUST NOT be used"). This is a finding about the certificate, not an
    /// unrecognised algorithm and not an unreadable certificate.
    NonConformingParameters {
        /// The algorithm family: `"RSA"` or `"EC"`.
        algorithm: &'static str,
        /// What the parameters field held: `"absent"`, `"NULL"`, or the tag found.
        found: String,
        /// The rule that was broken, with its RFC anchor.
        rule: &'static str,
    },
    /// The certificate did not parse, or its key structure was wrong. The reason is the `berkit` error class
    /// and offset where berkit refused it, else a short statement of what was missing.
    Unreadable(String),
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa { modulus_bits } => write!(f, "RSA {modulus_bits}"),
            Self::Ec { curve } => write!(f, "EC {}", curve.name()),
            Self::Unrecognised { what, oid } => write!(f, "unrecognised {what} OID {oid}"),
            Self::NonConformingParameters {
                algorithm,
                found,
                rule,
            } => write!(
                f,
                "{algorithm} key with non-conforming parameters ({found}): {rule}"
            ),
            Self::Unreadable(why) => write!(f, "certificate unreadable: {why}"),
        }
    }
}

/// Reads the public-key algorithm and size from a DER certificate.
#[must_use]
pub fn key_algorithm(certificate: &[u8]) -> KeyAlgorithm {
    read(certificate).unwrap_or_else(KeyAlgorithm::Unreadable)
}

const SEQUENCE: u64 = 16;
const OBJECT_IDENTIFIER: u64 = 6;
const BIT_STRING: u64 = 3;
const INTEGER: u64 = 2;
const NULL: u64 = 5;

const RSA_RULE: &str = "RFC 8017 Appendix A.1: the parameters of rsaEncryption SHALL be NULL";
const EC_RULE: &str = "RFC 5480 §2.1.1: the parameters of id-ecPublicKey MUST be present as a namedCurve OBJECT IDENTIFIER";

/// What an `AlgorithmIdentifier`'s fields after the OID held, for a finding. `algorithm[0]` is the OID.
fn describe_parameters(algorithm: &[Tlv<'_>], ec: bool) -> String {
    let (first, extra) = match algorithm {
        [_, p] => (p, false),
        [_, p, ..] => (p, true),
        [_] | [] => return "absent".into(),
    };
    let tag = first.tag();
    let name = if tag.class == Class::Universal && !tag.constructed && tag.number == NULL {
        if ec { "NULL (implicitCurve)" } else { "NULL" }.to_owned()
    } else if tag.class == Class::Universal && tag.constructed && tag.number == SEQUENCE {
        if ec {
            "SEQUENCE (specifiedCurve)"
        } else {
            "SEQUENCE"
        }
        .to_owned()
    } else {
        format!(
            "{:?} tag {} {}",
            tag.class,
            tag.number,
            if tag.constructed {
                "constructed"
            } else {
                "primitive"
            }
        )
    };
    if extra {
        format!("{name} followed by further fields")
    } else {
        name
    }
}

fn der(input: &[u8]) -> Result<Tlv<'_>, String> {
    Tlv::parse_exact(input, Mode::Der, &Limits::DEFAULT).map_err(|e| e.to_string())
}

fn is(t: &Tlv<'_>, number: u64, constructed: bool) -> bool {
    let tag = t.tag();
    tag.class == Class::Universal && tag.number == number && tag.constructed == constructed
}

fn children<'a>(t: &Tlv<'a>) -> Result<Vec<Tlv<'a>>, String> {
    t.children()
        .collect::<Result<Vec<_>, Error>>()
        .map_err(|e| e.to_string())
}

fn read(certificate: &[u8]) -> Result<KeyAlgorithm, String> {
    let cert = der(certificate)?;
    if !is(&cert, SEQUENCE, true) {
        return Err("Certificate is not a SEQUENCE".into());
    }
    let parts = children(&cert)?;
    let Some(tbs) = parts.first().filter(|t| is(t, SEQUENCE, true)) else {
        return Err("tbsCertificate is missing or not a SEQUENCE".into());
    };
    let fields = children(tbs)?;
    // RFC 5280 §4.1: [0] version (optional), serialNumber, signature, issuer, validity, subject, then
    // subjectPublicKeyInfo.
    let skip = usize::from(
        fields
            .first()
            .is_some_and(|t| t.tag().class == Class::ContextSpecific && t.tag().number == 0),
    );
    let Some(spki) = fields.get(skip + 5).filter(|t| is(t, SEQUENCE, true)) else {
        return Err("subjectPublicKeyInfo is missing or not a SEQUENCE".into());
    };
    let spki = children(spki)?;
    let [algorithm, key] = spki.as_slice() else {
        return Err("subjectPublicKeyInfo does not have two fields".into());
    };
    if !is(algorithm, SEQUENCE, true) || !is(key, BIT_STRING, false) {
        return Err("subjectPublicKeyInfo fields have the wrong types".into());
    }
    let algorithm = children(algorithm)?;
    let Some(oid) = algorithm
        .first()
        .filter(|t| is(t, OBJECT_IDENTIFIER, false))
    else {
        return Err("AlgorithmIdentifier has no OBJECT IDENTIFIER".into());
    };
    let oid = ObjectIdentifier::decode(oid.content(), Mode::Der).map_err(|e| e.to_string())?;
    if oid.contents() == OID_RSA_ENCRYPTION {
        // RFC 8017 Appendix A.1: the parameters of rsaEncryption SHALL be NULL (05 00).
        let conforming =
            matches!(algorithm.as_slice(), [_, p] if is(p, NULL, false) && p.content().is_empty());
        if !conforming {
            return Ok(KeyAlgorithm::NonConformingParameters {
                algorithm: "RSA",
                found: describe_parameters(&algorithm, false),
                rule: RSA_RULE,
            });
        }
        let bits = BitString::decode(key.content(), Mode::Der, false).map_err(|e| e.to_string())?;
        rsa_bits(&bits)
    } else if oid.contents() == OID_EC_PUBLIC_KEY {
        // ECParameters MUST always be present and be `namedCurve OBJECT IDENTIFIER`; `implicitCurve` (NULL) and
        // `specifiedCurve` (SEQUENCE) MUST NOT be used (RFC 5480 §2.1.1).
        let named = match algorithm.as_slice() {
            [_, p] if is(p, OBJECT_IDENTIFIER, false) => p,
            _ => {
                return Ok(KeyAlgorithm::NonConformingParameters {
                    algorithm: "EC",
                    found: describe_parameters(&algorithm, true),
                    rule: EC_RULE,
                });
            }
        };
        let curve =
            ObjectIdentifier::decode(named.content(), Mode::Der).map_err(|e| e.to_string())?;
        Ok(match Curve::from_oid(curve.contents()) {
            Some(curve) => KeyAlgorithm::Ec { curve },
            None => KeyAlgorithm::Unrecognised {
                what: "curve",
                oid: dotted(&curve),
            },
        })
    } else {
        Ok(KeyAlgorithm::Unrecognised {
            what: "algorithm",
            oid: dotted(&oid),
        })
    }
}

/// The modulus bit length of an `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`
/// (RFC 8017 Appendix A.1.1) held in a BIT STRING.
fn rsa_bits(bits: &BitString<'_>) -> Result<KeyAlgorithm, String> {
    if bits.unused_bits() != 0 {
        return Err("RSAPublicKey BIT STRING has unused bits".into());
    }
    let key = der(bits.data())?;
    if !is(&key, SEQUENCE, true) {
        return Err("RSAPublicKey is not a SEQUENCE".into());
    }
    let fields = children(&key)?;
    let [modulus, exponent] = fields.as_slice() else {
        return Err("RSAPublicKey does not have two fields".into());
    };
    if !is(modulus, INTEGER, false) || !is(exponent, INTEGER, false) {
        return Err("RSAPublicKey fields are not INTEGERs".into());
    }
    let modulus = integer::decode(modulus.content(), Mode::Der).map_err(|e| e.to_string())?;
    // `unsigned_bytes` drops the sign octet: a leading 00 that stops a high first bit reading as negative.
    let Some(magnitude) = modulus.unsigned_bytes().filter(|m| m[0] != 0) else {
        return Err("RSA modulus is zero or negative".into());
    };
    let spare = usize::try_from(magnitude[0].leading_zeros()).expect("at most 8");
    Ok(KeyAlgorithm::Rsa {
        modulus_bits: magnitude.len() * 8 - spare,
    })
}

fn dotted(oid: &ObjectIdentifier<'_>) -> String {
    oid.arcs()
        .map(|a| {
            a.to_u128()
                .map_or_else(|| "?".to_owned(), |n| n.to_string())
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dotted form each constant must decode to, as the RFC prints the OID.
    #[test]
    fn the_oid_constants_decode_to_the_dotted_oids_of_the_rfcs() {
        for (der, dotted_form) in [
            (&OID_RSA_ENCRYPTION[..], "1.2.840.113549.1.1.1"),
            (&OID_EC_PUBLIC_KEY[..], "1.2.840.10045.2.1"),
            (&OID_SECP256R1[..], "1.2.840.10045.3.1.7"),
            (&OID_SECP384R1[..], "1.3.132.0.34"),
            (&OID_SECP521R1[..], "1.3.132.0.35"),
        ] {
            let oid = ObjectIdentifier::decode(der, Mode::Der).expect("valid OID");
            assert_eq!(dotted(&oid), dotted_form);
        }
    }
}

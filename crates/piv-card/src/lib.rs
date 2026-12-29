//! Read-only `PC/SC` and PIV (NIST SP 800-73-5) smart-card inspection: certificate objects, key algorithms and
//! status words. It never authenticates to a card, generates a key or writes.
//!
//! The modules are layered: [`apdu`] frames bytes (the types are `apdu-core`'s), [`piv`] knows the
//! PIV application and its certificate objects (the AID, tags and `CertInfo` are `piv-model`'s), and
//! [`reader`] moves the bytes over PC/SC. Commands run through `apdu-exchange`, so an object longer
//! than one response is reassembled with GET RESPONSE.

pub mod apdu;
pub mod explain;
mod gzip;
pub mod inventory;
pub mod piv;
pub mod public_key;
pub mod reader;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "piv-card");
    }
}

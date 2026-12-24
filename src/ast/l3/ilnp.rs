//! Identifier-Locator Network Protocol (IPv6 Nonce) (`ilnp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6744 (IPv6 Destination Options Nonce type 0x8B). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Identifier-Locator Network Protocol (IPv6 Nonce) (`ilnp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IlnpSpec {
    /// ILNP nonce value (`nonce`, range/enum: `4 bytes`).
    pub nonce: Option<Vec<u8>>,
}

impl<'a> IlnpSpec {
    /// Applies a single parsed `ilnp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

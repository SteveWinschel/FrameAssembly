//! Transparent Ethernet Bridging Frame (0x6558) (`teb`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1701 / IEEE 802 (EtherType 0x6558). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Transparent Ethernet Bridging Frame (0x6558) (`teb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TebSpec {
    /// Inner Ethernet II frame bytes (`innerframe`, range/enum: `bytes`).
    pub innerframe: Option<Vec<u8>>,
}

impl<'a> TebSpec {
    /// Applies a single parsed `teb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("innerframe", FieldVal::Bytes(v)) => self.innerframe = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

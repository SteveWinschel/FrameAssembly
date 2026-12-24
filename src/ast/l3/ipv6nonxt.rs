//! IPv6 No Next Header (`ipv6nonxt`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8200 §4.7. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IPv6 No Next Header (`ipv6nonxt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ipv6nonxtSpec {
    /// Optional trailing bytes following IPv6 NH=59 header (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> Ipv6nonxtSpec {
    /// Applies a single parsed `ipv6nonxt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! ROHC over IP/IPsec (RFC 5856/5858) (`rohcinip`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5856 / RFC 5858 (IANA 142). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ROHC over IP/IPsec (RFC 5856/5858) (`rohcinip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RohcinipSpec {
    /// ROHC compressed packet bytes (e.g., IR-DYN/UO-0/small-CID) (`rohcpkt`, range/enum: `bytes`).
    pub rohcpkt: Option<Vec<u8>>,
}

impl<'a> RohcinipSpec {
    /// Applies a single parsed `rohcinip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rohcpkt", FieldVal::Bytes(v)) => self.rohcpkt = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

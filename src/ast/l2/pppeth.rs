//! Raw PPP over Ethernet Type (0x880B) (`pppeth`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE EtherType 0x880B / RFC 1661. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Raw PPP over Ethernet Type (0x880B) (`pppeth`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PppethSpec {
    /// PPP protocol ID (0xC021=LCP, 0x0021=IPv4) (`pppproto`, range/enum: `0..65535`).
    pub pppproto: Option<u16>,
    /// PPP payload bytes (`pppdata`, range/enum: `bytes`).
    pub pppdata: Option<Vec<u8>>,
}

impl<'a> PppethSpec {
    /// Applies a single parsed `pppeth` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pppproto", FieldVal::U64(v)) => {
                self.pppproto = Some(u16::try_from(*v).map_err(|_| "pppproto out of range")?);
            }
            ("pppdata", FieldVal::Bytes(v)) => self.pppdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

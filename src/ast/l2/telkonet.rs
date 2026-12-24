//! Telkonet Powerline Protocol (0x88A1) (`telkonet`) Abstract Syntax Tree definitions.
//!
//! Standard: Telkonet Powerline Communications (EtherType 0x88A1). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Telkonet Powerline Protocol (0x88A1) (`telkonet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TelkonetSpec {
    /// Telkonet packet type (`tktype`, range/enum: `0..255`).
    pub tktype: Option<u8>,
    /// Telkonet body bytes (`tkdata`, range/enum: `bytes`).
    pub tkdata: Option<Vec<u8>>,
}

impl<'a> TelkonetSpec {
    /// Applies a single parsed `telkonet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tktype", FieldVal::U64(v)) => {
                self.tktype = Some(u8::try_from(*v).map_err(|_| "tktype out of range")?);
            }
            ("tkdata", FieldVal::Bytes(v)) => self.tkdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

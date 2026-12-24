//! eero Mesh Ethernet Protocol (0x9104) (`eero`) Abstract Syntax Tree definitions.
//!
//! Standard: eero Mesh L2 (EtherType 0x9104). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// eero Mesh Ethernet Protocol (0x9104) (`eero`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EeroSpec {
    /// eero frame type (`etype`, range/enum: `0..65535`).
    pub etype: Option<u16>,
    /// eero payload bytes (`edata`, range/enum: `bytes`).
    pub edata: Option<Vec<u8>>,
}

impl<'a> EeroSpec {
    /// Applies a single parsed `eero` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("etype", FieldVal::U64(v)) => {
                self.etype = Some(u16::try_from(*v).map_err(|_| "etype out of range")?);
            }
            ("edata", FieldVal::Bytes(v)) => self.edata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

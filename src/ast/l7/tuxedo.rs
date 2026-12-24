//! Oracle / BEA Tuxedo ATMI (`tuxedo`) Abstract Syntax Tree definitions.
//!
//! Standard: Oracle Tuxedo ATMI wire framing (Wireshark packet-tuxedo.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Oracle / BEA Tuxedo ATMI (`tuxedo`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TuxedoSpec {
    /// Tuxedo message magic (`magic`, range/enum: `0x91039875`).
    pub magic: Option<u32>,
    /// ATMI opcode (`opcode`, range/enum: `0..4294967295`).
    pub opcode: Option<u32>,
    /// Tuxedo message payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> TuxedoSpec {
    /// Applies a single parsed `tuxedo` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

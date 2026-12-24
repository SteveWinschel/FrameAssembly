//! ISO 8602 Connectionless Transport Protocol (CLTP) (`cltp`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO 8602 / X.234 (IP proto 29, UD TPDU 0x40). Layer: `L4` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// ISO 8602 Connectionless Transport Protocol (CLTP) (`cltp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CltpSpec {
    /// TPDU header length indicator (`li`, range/enum: `1..254`).
    pub li: Option<u8>,
    /// TPDU code (0x40=UD) (`tpdu`, range/enum: `0..255`).
    pub tpdu: Option<u8>,
}

impl<'a> CltpSpec {
    /// Applies a single parsed `cltp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("li", FieldVal::U64(v)) => {
                self.li = Some(u8::try_from(*v).map_err(|_| "li out of range")?);
            }
            ("tpdu", FieldVal::U64(v)) => {
                self.tpdu = Some(u8::try_from(*v).map_err(|_| "tpdu out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

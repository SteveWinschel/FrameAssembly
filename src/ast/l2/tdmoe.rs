//! Digium TDMoE Protocol (0xD00D) (`tdmoe`) Abstract Syntax Tree definitions.
//!
//! Standard: Digium/Asterisk DAHDI TDMoE (EtherType 0xD00D). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Digium TDMoE Protocol (0xD00D) (`tdmoe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TdmoeSpec {
    /// TDMoE subaddress (`subaddr`, range/enum: `0..65535`).
    pub subaddr: Option<u16>,
    /// Samples per channel (`samples`, range/enum: `0..255`).
    pub samples: Option<u8>,
    /// TDMoE flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Channel count (`channels`, range/enum: `0..255`).
    pub channels: Option<u8>,
}

impl<'a> TdmoeSpec {
    /// Applies a single parsed `tdmoe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subaddr", FieldVal::U64(v)) => {
                self.subaddr = Some(u16::try_from(*v).map_err(|_| "subaddr out of range")?);
            }
            ("samples", FieldVal::U64(v)) => {
                self.samples = Some(u8::try_from(*v).map_err(|_| "samples out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("channels", FieldVal::U64(v)) => {
                self.channels = Some(u8::try_from(*v).map_err(|_| "channels out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

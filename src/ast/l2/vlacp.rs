//! Avaya/Nortel Virtual LACP (0x8103) (`vlacp`) Abstract Syntax Tree definitions.
//!
//! Standard: Avaya/Nortel VLACP (EtherType 0x8103). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Avaya/Nortel Virtual LACP (0x8103) (`vlacp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VlacpSpec {
    /// VLACP subtype (0x02) (`subtype`, range/enum: `0..255`).
    pub subtype: Option<u8>,
    /// VLACP version (0x01) (`ver`, range/enum: `0..255`).
    pub ver: Option<u8>,
    /// Hold timer (`holdtime`, range/enum: `0..65535`).
    pub holdtime: Option<u16>,
}

impl<'a> VlacpSpec {
    /// Applies a single parsed `vlacp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?);
            }
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("holdtime", FieldVal::U64(v)) => {
                self.holdtime = Some(u16::try_from(*v).map_err(|_| "holdtime out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

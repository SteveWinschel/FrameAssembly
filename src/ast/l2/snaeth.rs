//! IBM SNA over Ethernet (0x80D5) (`snaeth`) Abstract Syntax Tree definitions.
//!
//! Standard: IBM SNA Ethernet Type 0x80D5. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IBM SNA over Ethernet (0x80D5) (`snaeth`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnaethSpec {
    /// Inner LLC PDU length (`snalen`, range/enum: `3..65535`).
    pub snalen: Option<u16>,
    /// Padding byte (`padbyte`, range/enum: `0..255`).
    pub padbyte: Option<u8>,
    /// LLC DSAP (0x04=SNA) (`dsap`, range/enum: `0..255`).
    pub dsap: Option<u8>,
    /// LLC SSAP (0x04=SNA) (`ssap`, range/enum: `0..255`).
    pub ssap: Option<u8>,
    /// LLC control (0x03=UI) (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
}

impl<'a> SnaethSpec {
    /// Applies a single parsed `snaeth` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("snalen", FieldVal::U64(v)) => {
                self.snalen = Some(u16::try_from(*v).map_err(|_| "snalen out of range")?);
            }
            ("padbyte", FieldVal::U64(v)) => {
                self.padbyte = Some(u8::try_from(*v).map_err(|_| "padbyte out of range")?);
            }
            ("dsap", FieldVal::U64(v)) => {
                self.dsap = Some(u8::try_from(*v).map_err(|_| "dsap out of range")?);
            }
            ("ssap", FieldVal::U64(v)) => {
                self.ssap = Some(u8::try_from(*v).map_err(|_| "ssap out of range")?);
            }
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

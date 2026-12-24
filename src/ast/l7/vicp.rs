//! Teledyne LeCroy VICP (`vicp`) Abstract Syntax Tree definitions.
//!
//! Standard: Teledyne LeCroy Virtual Instrument Control Protocol (TCP 1861). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Teledyne LeCroy VICP (`vicp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VicpSpec<'a> {
    /// VICP operation flags (0x81=DATA+EOI) (`operation`, range/enum: `0..255`).
    pub operation: Option<u8>,
    /// VICP header version (`version`, range/enum: `1`).
    pub version: Option<u8>,
    /// Sequence number (`sequence`, range/enum: `0..255`).
    pub sequence: Option<u8>,
    /// Reserved/unused byte (`unused`, range/enum: `0..255`).
    pub unused: Option<u8>,
    /// Payload byte length (`length`, range/enum: `0..65535`).
    pub length: Option<u32>,
    /// SCPI/instrument command payload (`data`, range/enum: `bytes`).
    pub data: Option<&'a str>,
}

impl<'a> VicpSpec<'a> {
    /// Applies a single parsed `vicp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("operation", FieldVal::U64(v)) => {
                self.operation = Some(u8::try_from(*v).map_err(|_| "operation out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("sequence", FieldVal::U64(v)) => {
                self.sequence = Some(u8::try_from(*v).map_err(|_| "sequence out of range")?);
            }
            ("unused", FieldVal::U64(v)) => {
                self.unused = Some(u8::try_from(*v).map_err(|_| "unused out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

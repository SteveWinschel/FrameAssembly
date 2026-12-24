//! ZVT Kassenschnittstelle (German POS EFT) (`zvt`) Abstract Syntax Tree definitions.
//!
//! Standard: ZVT Protocol Specification v13.10 (Electronic Cash Terminal Interface). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZVT Kassenschnittstelle (German POS EFT) (`zvt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZvtSpec {
    /// Command class (0x06=Command, 0x80=Ack, 0x84=Nak) (`ccrc`, range/enum: `0..255`).
    pub ccrc: Option<u8>,
    /// Instruction/return code (`aprc`, range/enum: `0..255`).
    pub aprc: Option<u8>,
    /// APDU payload length (`length`, range/enum: `0..255`).
    pub length: Option<u8>,
    /// ZVT BMP TLV data bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ZvtSpec {
    /// Applies a single parsed `zvt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ccrc", FieldVal::U64(v)) => {
                self.ccrc = Some(u8::try_from(*v).map_err(|_| "ccrc out of range")?);
            }
            ("aprc", FieldVal::U64(v)) => {
                self.aprc = Some(u8::try_from(*v).map_err(|_| "aprc out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u8::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

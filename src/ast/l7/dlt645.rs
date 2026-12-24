//! DL/T 645-2007 Smart Electricity Meter (`dlt645`) Abstract Syntax Tree definitions.
//!
//! Standard: DL/T 645-2007 (Chinese National Standard, Multi-function Energy Meter Comm Protocol). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DL/T 645-2007 Smart Electricity Meter (`dlt645`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dlt645Spec {
    /// Count of leading 0xFE wake-up bytes (`fepreamble`, range/enum: `0..=4`).
    pub fepreamble: Option<u8>,
    /// 6-byte BCD meter address (LE) (`meteraddr`, range/enum: `6 bytes`).
    pub meteraddr: Option<Vec<u8>>,
    /// Control code (0x11=Read Data, 0x91=Read Resp) (`ctrl`, range/enum: `0..=255`).
    pub ctrl: Option<u8>,
    /// 4-byte data identifier (encoded +0x33) (`dataid`, range/enum: `0..2^32-1`).
    pub dataid: Option<u32>,
    /// Additional data bytes (encoded +0x33) (`data`, range/enum: `0..200 bytes`).
    pub data: Option<Vec<u8>>,
    /// Optional 8-bit CS override (`checksum`, range/enum: `0..=255`).
    pub checksum: Option<u8>,
}

impl<'a> Dlt645Spec {
    /// Applies a single parsed `dlt645` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("fepreamble", FieldVal::U64(v)) => {
                self.fepreamble = Some(u8::try_from(*v).map_err(|_| "fepreamble out of range")?);
            }
            ("meteraddr", FieldVal::Bytes(v)) => self.meteraddr = Some(v.clone()),
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("dataid", FieldVal::U64(v)) => {
                self.dataid = Some(u32::try_from(*v).map_err(|_| "dataid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u8::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

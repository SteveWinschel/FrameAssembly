//! IEEE 802.3 MAC Control (PAUSE) (`macc`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.3 Annex 31B. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802.3 MAC Control (PAUSE) (`macc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaccSpec<'a> {
    /// 16-bit MAC Control opcode (0x0001 PAUSE) (`opcode`, range/enum: `pause|gate|report|registerreq|register|registerack|u16`).
    pub opcode: Option<&'a str>,
    /// PAUSE time in 512-bit quanta (`quanta`, range/enum: `0..=65535`).
    pub quanta: Option<u16>,
    /// Zero padding length to 60B Ethernet frame (`padlen`, range/enum: `0..=42`).
    pub padlen: Option<u8>,
    /// MPCP timestamp field (when opcode!=pause) (`timestamp`, range/enum: `0..=4294967295`).
    pub timestamp: Option<u32>,
    /// MPCP gate grant count (`grantcount`, range/enum: `0..=4`).
    pub grantcount: Option<u8>,
    /// MPCP register/report flags (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// MPCP assigned Logical Link ID (`llid`, range/enum: `0..=65535`).
    pub llid: Option<u16>,
    /// MPCP sync time (`synctime`, range/enum: `0..=65535`).
    pub synctime: Option<u16>,
    /// MPCP echoed pending grants (`echoed`, range/enum: `0..=65535`).
    pub echoed: Option<u16>,
    /// Custom MAC Control payload bytes (`data`, range/enum: `0..=42 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> MaccSpec<'a> {
    /// Applies a single parsed `macc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::Str(v)) => self.opcode = Some(*v),
            ("quanta", FieldVal::U64(v)) => {
                self.quanta = Some(u16::try_from(*v).map_err(|_| "quanta out of range")?)
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("grantcount", FieldVal::U64(v)) => {
                self.grantcount = Some(u8::try_from(*v).map_err(|_| "grantcount out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("llid", FieldVal::U64(v)) => {
                self.llid = Some(u16::try_from(*v).map_err(|_| "llid out of range")?)
            }
            ("synctime", FieldVal::U64(v)) => {
                self.synctime = Some(u16::try_from(*v).map_err(|_| "synctime out of range")?)
            }
            ("echoed", FieldVal::U64(v)) => {
                self.echoed = Some(u16::try_from(*v).map_err(|_| "echoed out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

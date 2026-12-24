//! RFC 5040 / RFC 5041 / RFC 5044 iWARP MPA/DDP/RDMAP protocol (`rdmap`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// RFC 5040 / RFC 5041 / RFC 5044 iWARP MPA/DDP/RDMAP protocol (`rdmap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RdmapSpec {
    /// DDP Tagged flag `T` (default `false`).
    pub tagged: Option<bool>,
    /// DDP Last flag `L` (default `true`).
    pub last: Option<bool>,
    /// DDP version bits (default `1`).
    pub ddpver: Option<u8>,
    /// RDMAP opcode (default `3` Send).
    pub opcode: Option<u8>,
    /// Untagged DDP Queue Number (default `0`).
    pub qn: Option<u32>,
    /// Untagged DDP Message Sequence Number (default `1`).
    pub msn: Option<u32>,
    /// Untagged DDP Message Offset (default `0`).
    pub mo: Option<u32>,
    /// Tagged DDP Steering Tag (default `0`).
    pub stag: Option<u32>,
    /// Tagged DDP Offset (default `0`).
    pub offset: Option<u64>,
    /// Append RFC 5044 Castagnoli CRC-32C (default `true`).
    pub crc: Option<bool>,
}

impl<'a> RdmapSpec {
    /// Applies a single parsed `rdmap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tagged", FieldVal::Bool(v)) => self.tagged = Some(*v),
            ("tagged", FieldVal::Flag) => self.tagged = Some(true),
            ("last", FieldVal::Bool(v)) => self.last = Some(*v),
            ("last", FieldVal::Flag) => self.last = Some(true),
            ("ddpver", FieldVal::U64(v)) => {
                self.ddpver = Some(u8::try_from(*v).map_err(|_| "ddpver out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("qn", FieldVal::U64(v)) => {
                self.qn = Some(u32::try_from(*v).map_err(|_| "qn out of range")?)
            }
            ("msn", FieldVal::U64(v)) => {
                self.msn = Some(u32::try_from(*v).map_err(|_| "msn out of range")?)
            }
            ("mo", FieldVal::U64(v)) => {
                self.mo = Some(u32::try_from(*v).map_err(|_| "mo out of range")?)
            }
            ("stag", FieldVal::U64(v)) => {
                self.stag = Some(u32::try_from(*v).map_err(|_| "stag out of range")?)
            }
            ("offset", FieldVal::U64(v)) => self.offset = Some(*v),
            ("crc", FieldVal::Bool(v)) => self.crc = Some(*v),
            ("crc", FieldVal::Flag) => self.crc = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Tencent OICQ / QQ Instant Messaging (`oicq`) Abstract Syntax Tree definitions.
//!
//! Standard: Tencent OICQ/QQ wire spec (Wireshark packet-oicq.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tencent OICQ / QQ Instant Messaging (`oicq`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OicqSpec {
    /// OICQ framing start flag (`flag`, range/enum: `0x02`).
    pub flag: Option<u8>,
    /// OICQ client version tag (`version`, range/enum: `0..65535`).
    pub version: Option<u16>,
    /// OICQ command opcode (`command`, range/enum: `0..65535`).
    pub command: Option<u16>,
    /// OICQ sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// OICQ numeric user ID (`qqid`, range/enum: `0..4294967295`).
    pub qqid: Option<u32>,
    /// Encrypted OICQ body bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> OicqSpec {
    /// Applies a single parsed `oicq` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flag", FieldVal::U64(v)) => {
                self.flag = Some(u8::try_from(*v).map_err(|_| "flag out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u16::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("qqid", FieldVal::U64(v)) => {
                self.qqid = Some(u32::try_from(*v).map_err(|_| "qqid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

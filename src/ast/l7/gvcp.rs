//! GigE Vision Control Protocol (GVCP) (`gvcp`) Abstract Syntax Tree definitions.
//!
//! Standard: AIA/EMVA GigE Vision 2.x (GenICam). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// GigE Vision Control Protocol (GVCP) (`gvcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GvcpSpec<'a> {
    /// GVCP message key code (default 0x42 for commands) (`key`, range/enum: `0..=255`).
    pub key: Option<u8>,
    /// Command flags (0x01=AckReq, 0x10=AllowBcastAck) (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// GVCP command opcode (0x0002 DISCOVERY_CMD) (`cmd`, range/enum: `discovery|forceip|readreg|writereg|readmem|writemem|packetresend|u16`).
    pub cmd: Option<&'a str>,
    /// ACK status code (used for ACK frames) (`status`, range/enum: `0..=65535`).
    pub status: Option<u16>,
    /// 16-bit request/reply correlation ID (`reqid`, range/enum: `0..=65535`).
    pub reqid: Option<u16>,
    /// Emit ACK header layout (status+ack_code+len+ack_id) (`isack`, range/enum: `true|false`).
    pub isack: Option<bool>,
    /// Register/memory address for readreg/writereg/readmem (`regaddr`, range/enum: `0..=4294967295`).
    pub regaddr: Option<u32>,
    /// Register value for writereg (`regval`, range/enum: `0..=4294967295`).
    pub regval: Option<u32>,
    /// Byte count for readmem (`memcount`, range/enum: `1..=512`).
    pub memcount: Option<u16>,
    /// Custom GVCP command/ACK payload bytes (`data`, range/enum: `0..=512 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> GvcpSpec<'a> {
    /// Applies a single parsed `gvcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("key", FieldVal::U64(v)) => {
                self.key = Some(u8::try_from(*v).map_err(|_| "key out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u16::try_from(*v).map_err(|_| "reqid out of range")?)
            }
            ("isack", FieldVal::Bool(v)) => self.isack = Some(*v),
            ("isack", FieldVal::Flag) => self.isack = Some(true),
            ("regaddr", FieldVal::U64(v)) => {
                self.regaddr = Some(u32::try_from(*v).map_err(|_| "regaddr out of range")?)
            }
            ("regval", FieldVal::U64(v)) => {
                self.regval = Some(u32::try_from(*v).map_err(|_| "regval out of range")?)
            }
            ("memcount", FieldVal::U64(v)) => {
                self.memcount = Some(u16::try_from(*v).map_err(|_| "memcount out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

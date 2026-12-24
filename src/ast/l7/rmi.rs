//! Java Remote Method Invocation (JRMI) (`rmi`) Abstract Syntax Tree definitions.
//!
//! Standard: Oracle Java RMI Wire Protocol (JRMI, IANA TCP 1099). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Java Remote Method Invocation (JRMI) (`rmi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RmiSpec<'a> {
    /// JRMI wire protocol version (`rmiver`, range/enum: `1..2`).
    pub rmiver: Option<u16>,
    /// Sub-protocol (0x4b=StreamProtocol, 0x4c=SingleOpProtocol, 0x4d=MultiplexProtocol) (`rmiproto`, range/enum: `0x4b|0x4c|0x4d`).
    pub rmiproto: Option<u8>,
    /// Shortcut for StreamProtocol (0x4b) (`streamproto`, range/enum: `bool`).
    pub streamproto: bool,
    /// Shortcut for SingleOpProtocol (0x4c) (`singleop`, range/enum: `bool`).
    pub singleop: bool,
    /// Shortcut for MultiplexProtocol (0x4d) (`multiplex`, range/enum: `bool`).
    pub multiplex: bool,
    /// Input/output message type (0x50=Call, 0x51=ReturnData, 0x52=Ping, 0x53=PingAck, 0x54=DgcAck) (`msgop`, range/enum: `0x50..0x54`).
    pub msgop: Option<u8>,
    /// Suggested client endpoint hostname (`endpoint`, range/enum: `utf8`).
    pub endpoint: Option<&'a str>,
    /// Suggested client endpoint port (`endport`, range/enum: `0..65535`).
    pub endport: Option<u32>,
    /// Java serialization stream magic header (`sermagic`, range/enum: `0x0000..0xffff`).
    pub sermagic: Option<u16>,
    /// Java serialization stream version (`server`, range/enum: `1..10`).
    pub server: Option<u16>,
    /// Target ObjID number (`objid`, range/enum: `0..18446744073709551615`).
    pub objid: Option<u64>,
    /// Raw Java serialized invocation data (`serdata`, range/enum: `bytes`).
    pub serdata: Option<Vec<u8>>,
}

impl<'a> RmiSpec<'a> {
    /// Applies a single parsed `rmi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rmiver", FieldVal::U64(v)) => {
                self.rmiver = Some(u16::try_from(*v).map_err(|_| "rmiver out of range")?)
            }
            ("rmiproto", FieldVal::U64(v)) => {
                self.rmiproto = Some(u8::try_from(*v).map_err(|_| "rmiproto out of range")?)
            }
            ("streamproto", FieldVal::Flag) => self.streamproto = true,
            ("singleop", FieldVal::Flag) => self.singleop = true,
            ("multiplex", FieldVal::Flag) => self.multiplex = true,
            ("msgop", FieldVal::U64(v)) => {
                self.msgop = Some(u8::try_from(*v).map_err(|_| "msgop out of range")?)
            }
            ("endpoint", FieldVal::Str(v)) => self.endpoint = Some(*v),
            ("endport", FieldVal::U64(v)) => {
                self.endport = Some(u32::try_from(*v).map_err(|_| "endport out of range")?)
            }
            ("sermagic", FieldVal::U64(v)) => {
                self.sermagic = Some(u16::try_from(*v).map_err(|_| "sermagic out of range")?)
            }
            ("server", FieldVal::U64(v)) => {
                self.server = Some(u16::try_from(*v).map_err(|_| "server out of range")?)
            }
            ("objid", FieldVal::U64(v)) => self.objid = Some(*v),
            ("serdata", FieldVal::Bytes(v)) => self.serdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

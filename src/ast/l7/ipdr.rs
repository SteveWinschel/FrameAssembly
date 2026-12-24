//! Internet Protocol Detail Record (IPDR/SP) (`ipdr`) Abstract Syntax Tree definitions.
//!
//! Standard: TM Forum IPDR/SP 2.0. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Internet Protocol Detail Record (IPDR/SP) (`ipdr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpdrSpec {
    /// Message ID 0x40 (KEEP_ALIVE) (`keepalive`, range/enum: `bool`).
    pub keepalive: bool,
    /// Message ID 0x05 (CONNECT) (`connect`, range/enum: `bool`).
    pub connect: bool,
    /// Message ID 0x06 (CONNECT_RESPONSE) (`connectresp`, range/enum: `bool`).
    pub connectresp: bool,
    /// Message ID 0x07 (DISCONNECT) (`disconnect`, range/enum: `bool`).
    pub disconnect: bool,
    /// Message ID 0x08 (SESSION_START) (`sessionstart`, range/enum: `bool`).
    pub sessionstart: bool,
    /// Message ID 0x09 (SESSION_STOP) (`sessionstop`, range/enum: `bool`).
    pub sessionstop: bool,
    /// Message ID 0x10 (TEMPLATE_DATA) (`template`, range/enum: `bool`).
    pub template: bool,
    /// Message ID 0x21 (DATA_ACK) (`dataack`, range/enum: `bool`).
    pub dataack: bool,
    /// IPDR/SP protocol version (`version`, range/enum: `1..3`).
    pub version: Option<u8>,
    /// 8-bit IPDR/SP message ID (`msgid`, range/enum: `0..255`).
    pub msgid: Option<u8>,
    /// 8-bit session identifier (`sessionid`, range/enum: `0..255`).
    pub sessionid: Option<u8>,
    /// Message flags octet (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Optional XDR data/template body (`body`, range/enum: `hex bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> IpdrSpec {
    /// Applies a single parsed `ipdr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("keepalive", FieldVal::Flag) => self.keepalive = true,
            ("connect", FieldVal::Flag) => self.connect = true,
            ("connectresp", FieldVal::Flag) => self.connectresp = true,
            ("disconnect", FieldVal::Flag) => self.disconnect = true,
            ("sessionstart", FieldVal::Flag) => self.sessionstart = true,
            ("sessionstop", FieldVal::Flag) => self.sessionstop = true,
            ("template", FieldVal::Flag) => self.template = true,
            ("dataack", FieldVal::Flag) => self.dataack = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u8::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u8::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

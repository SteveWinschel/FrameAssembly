//! MikroTik MAC-Telnet (`mactelnet`) Abstract Syntax Tree definitions.
//!
//! Standard: MikroTik RouterOS MAC-Telnet (UDP 20561). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;

/// MikroTik MAC-Telnet (`mactelnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MactelnetSpec {
    /// MAC-Telnet version (1) (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// Packet type (0=Start, 1=Data, 2=Ack, 255=End) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Shorthand for Start (0) (`start`, range/enum: `bool`).
    pub start: Option<bool>,
    /// Shorthand for Data (1) (`data`, range/enum: `bool`).
    pub data: Option<bool>,
    /// Shorthand for Ack (2) (`ackpkt`, range/enum: `bool`).
    pub ackpkt: Option<bool>,
    /// Shorthand for End (255) (`endpkt`, range/enum: `bool`).
    pub endpkt: Option<bool>,
    /// Client MAC inside header (`srcmacval`, range/enum: `MAC`).
    pub srcmacval: Option<[u8; 6]>,
    /// Router MAC inside header (`dstmacval`, range/enum: `MAC`).
    pub dstmacval: Option<[u8; 6]>,
    /// 16-bit session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Client type (0x0015=MAC-Telnet) (`clienttype`, range/enum: `0..65535`).
    pub clienttype: Option<u16>,
    /// Byte counter (`counter`, range/enum: `0..4294967295`).
    pub counter: Option<u32>,
}

impl<'a> MactelnetSpec {
    /// Applies a single parsed `mactelnet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("start", FieldVal::Bool(v)) => self.start = Some(*v),
            ("start", FieldVal::Flag) => self.start = Some(true),
            ("data", FieldVal::Bool(v)) => self.data = Some(*v),
            ("data", FieldVal::Flag) => self.data = Some(true),
            ("ackpkt", FieldVal::Bool(v)) => self.ackpkt = Some(*v),
            ("ackpkt", FieldVal::Flag) => self.ackpkt = Some(true),
            ("endpkt", FieldVal::Bool(v)) => self.endpkt = Some(*v),
            ("endpkt", FieldVal::Flag) => self.endpkt = Some(true),
            ("srcmacval", FieldVal::Mac(v)) => self.srcmacval = Some(*v),
            ("dstmacval", FieldVal::Mac(v)) => self.dstmacval = Some(*v),
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("clienttype", FieldVal::U64(v)) => {
                self.clienttype = Some(u16::try_from(*v).map_err(|_| "clienttype out of range")?)
            }
            ("counter", FieldVal::U64(v)) => {
                self.counter = Some(u32::try_from(*v).map_err(|_| "counter out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

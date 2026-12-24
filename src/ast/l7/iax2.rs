//! Inter-Asterisk eXchange v2 (`iax2`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5456. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Inter-Asterisk eXchange v2 (`iax2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Iax2Spec {
    /// IAX frame type=6, subclass=0x1E (POKE) (`poke`, range/enum: `bool`).
    pub poke: bool,
    /// IAX frame type=6, subclass=0x01 (NEW) (`newcall`, range/enum: `bool`).
    pub newcall: bool,
    /// IAX frame type=6, subclass=0x07 (ACCEPT) (`accept`, range/enum: `bool`).
    pub accept: bool,
    /// IAX frame type=6, subclass=0x05 (HANGUP) (`hangup`, range/enum: `bool`).
    pub hangup: bool,
    /// IAX frame type=6, subclass=0x04 (ACK) (`ackframe`, range/enum: `bool`).
    pub ackframe: bool,
    /// IAX frame type=6, subclass=0x02 (PING) (`ping`, range/enum: `bool`).
    pub ping: bool,
    /// IAX frame type=6, subclass=0x03 (PONG) (`pong`, range/enum: `bool`).
    pub pong: bool,
    /// IAX frame type=6, subclass=0x0D (REGREQ) (`regreq`, range/enum: `bool`).
    pub regreq: bool,
    /// Emit 4-byte media Mini Frame instead of 12-byte Full Frame (`mini`, range/enum: `bool`).
    pub mini: bool,
    /// 15-bit Source Call Number (`srccall`, range/enum: `0..32767`).
    pub srccall: Option<u16>,
    /// 15-bit Destination Call Number (`dstcall`, range/enum: `0..32767`).
    pub dstcall: Option<u16>,
    /// 32-bit (or low 16-bit mini) timestamp in ms (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Outbound sequence number (`oseqno`, range/enum: `0..255`).
    pub oseqno: Option<u8>,
    /// Inbound sequence number (`iseqno`, range/enum: `0..255`).
    pub iseqno: Option<u8>,
    /// IAX2 frame type (`frametype`, range/enum: `1..11`).
    pub frametype: Option<u8>,
    /// IAX2 subclass byte (`subclass`, range/enum: `0..255`).
    pub subclass: Option<u8>,
}

impl<'a> Iax2Spec {
    /// Applies a single parsed `iax2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("poke", FieldVal::Flag) => self.poke = true,
            ("newcall", FieldVal::Flag) => self.newcall = true,
            ("accept", FieldVal::Flag) => self.accept = true,
            ("hangup", FieldVal::Flag) => self.hangup = true,
            ("ackframe", FieldVal::Flag) => self.ackframe = true,
            ("ping", FieldVal::Flag) => self.ping = true,
            ("pong", FieldVal::Flag) => self.pong = true,
            ("regreq", FieldVal::Flag) => self.regreq = true,
            ("mini", FieldVal::Flag) => self.mini = true,
            ("srccall", FieldVal::U64(v)) => {
                self.srccall = Some(u16::try_from(*v).map_err(|_| "srccall out of range")?)
            }
            ("dstcall", FieldVal::U64(v)) => {
                self.dstcall = Some(u16::try_from(*v).map_err(|_| "dstcall out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("oseqno", FieldVal::U64(v)) => {
                self.oseqno = Some(u8::try_from(*v).map_err(|_| "oseqno out of range")?)
            }
            ("iseqno", FieldVal::U64(v)) => {
                self.iseqno = Some(u8::try_from(*v).map_err(|_| "iseqno out of range")?)
            }
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u8::try_from(*v).map_err(|_| "frametype out of range")?)
            }
            ("subclass", FieldVal::U64(v)) => {
                self.subclass = Some(u8::try_from(*v).map_err(|_| "subclass out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

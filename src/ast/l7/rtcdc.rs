//! WebRTC DataChannel Establishment Protocol (`rtcdc`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8832. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;

/// WebRTC DataChannel Establishment Protocol (`rtcdc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtcdcSpec<'a> {
    /// Message Type 0x03 (DATA_CHANNEL_OPEN) (`openreq`, range/enum: `bool`).
    pub openreq: bool,
    /// Message Type 0x02 (DATA_CHANNEL_ACK) (`openack`, range/enum: `bool`).
    pub openack: bool,
    /// DCEP message type octet (`msgtype`, range/enum: `2..3`).
    pub msgtype: Option<u8>,
    /// Channel Type (0x00=reliable, 0x80=unord, 0x01=rexmit, 0x02=timed) (`chantype`, range/enum: `0..255`).
    pub chantype: Option<u8>,
    /// Channel priority (`priority`, range/enum: `0..65535`).
    pub priority: Option<u16>,
    /// Reliability parameter (`reliability`, range/enum: `0..4294967295`).
    pub reliability: Option<u32>,
    /// Data channel label (`label`, range/enum: `UTF-8`).
    pub label: Option<&'a str>,
    /// Data channel subprotocol string (`subproto`, range/enum: `UTF-8`).
    pub subproto: Option<&'a str>,
    /// Clear unordered bit (0x80) in channel type (`ordered`, range/enum: `bool`).
    pub ordered: bool,
    /// Set unordered bit (0x80) in channel type (`unordered`, range/enum: `bool`).
    pub unordered: bool,
}

impl<'a> RtcdcSpec<'a> {
    /// Applies a single parsed `rtcdc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("openreq", FieldVal::Flag) => self.openreq = true,
            ("openack", FieldVal::Flag) => self.openack = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("chantype", FieldVal::U64(v)) => {
                self.chantype = Some(u8::try_from(*v).map_err(|_| "chantype out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u16::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("reliability", FieldVal::U64(v)) => {
                self.reliability = Some(u32::try_from(*v).map_err(|_| "reliability out of range")?)
            }
            ("label", FieldVal::Str(v)) => self.label = Some(*v),
            ("subproto", FieldVal::Str(v)) => self.subproto = Some(*v),
            ("ordered", FieldVal::Flag) => self.ordered = true,
            ("unordered", FieldVal::Flag) => self.unordered = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

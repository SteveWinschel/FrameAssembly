//! Router-port Group Management Protocol (RGMP) (`rgmp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3488. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Router-port Group Management Protocol (RGMP) (`rgmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RgmpSpec {
    /// RGMP type (0xFF=Hello, 0xFE=Bye, 0xFD=Join, 0xFC=Leave) (`msgtype`, range/enum: `0xFC..0xFF`).
    pub msgtype: Option<u8>,
    /// Shorthand for Hello (0xFF) (`hello`, range/enum: `bool`).
    pub hello: Option<bool>,
    /// Shorthand for Bye (0xFE) (`bye`, range/enum: `bool`).
    pub bye: Option<bool>,
    /// Shorthand for Join (0xFD) (`join`, range/enum: `bool`).
    pub join: Option<bool>,
    /// Shorthand for Leave (0xFC) (`leave`, range/enum: `bool`).
    pub leave: Option<bool>,
    /// Reserved code byte (0) (`code`, range/enum: `0..255`).
    pub code: Option<u8>,
    /// RFC 1071 ones-complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Multicast group IPv4 address (`group`, range/enum: `IPv4`).
    pub group: Option<IpAddr>,
    /// Use 224.0.0.25 All-RGMP-Routers destination (`mcastdst`, range/enum: `bool`).
    pub mcastdst: Option<bool>,
    /// Use IP TTL=1 per RFC 3488 (`ttlone`, range/enum: `bool`).
    pub ttlone: Option<bool>,
}

impl<'a> RgmpSpec {
    /// Applies a single parsed `rgmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("hello", FieldVal::Bool(v)) => self.hello = Some(*v),
            ("hello", FieldVal::Flag) => self.hello = Some(true),
            ("bye", FieldVal::Bool(v)) => self.bye = Some(*v),
            ("bye", FieldVal::Flag) => self.bye = Some(true),
            ("join", FieldVal::Bool(v)) => self.join = Some(*v),
            ("join", FieldVal::Flag) => self.join = Some(true),
            ("leave", FieldVal::Bool(v)) => self.leave = Some(*v),
            ("leave", FieldVal::Flag) => self.leave = Some(true),
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("group", FieldVal::Ip(v)) => self.group = Some(*v),
            ("mcastdst", FieldVal::Bool(v)) => self.mcastdst = Some(*v),
            ("mcastdst", FieldVal::Flag) => self.mcastdst = Some(true),
            ("ttlone", FieldVal::Bool(v)) => self.ttlone = Some(*v),
            ("ttlone", FieldVal::Flag) => self.ttlone = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

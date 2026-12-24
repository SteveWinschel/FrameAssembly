//! LIFX LAN Protocol (`lifx`) Abstract Syntax Tree definitions.
//!
//! Standard: LIFX LAN Protocol Specification (<https://lan.developer.lifx.com/docs/packet-contents>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// LIFX LAN Protocol (`lifx`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LifxSpec {
    /// Frame origin (0) (`origin`, range/enum: `0..=3`).
    pub origin: Option<u8>,
    /// Broadcast tagged flag (`tagged`, range/enum: `true|false`).
    pub tagged: Option<bool>,
    /// Addressable flag (always 1) (`addressable`, range/enum: `true|false`).
    pub addressable: Option<bool>,
    /// LIFX protocol constant (1024) (`protocol`, range/enum: `1024..=1024`).
    pub protocol: Option<u16>,
    /// Client source identifier (`source`, range/enum: `0..2^32-1`).
    pub source: Option<u32>,
    /// Device 6B MAC + 2B zero pad (`target`, range/enum: `8 bytes`).
    pub target: Option<Vec<u8>>,
    /// Response required bit (`resreq`, range/enum: `true|false`).
    pub resreq: Option<bool>,
    /// Acknowledge required bit (`ackreq`, range/enum: `true|false`).
    pub ackreq: Option<bool>,
    /// Sequence number (`seqno`, range/enum: `0..=255`).
    pub seqno: Option<u8>,
    /// Message type (2=GetService, 101=GetColor, 117=SetPower) (`msgtype`, range/enum: `1..=65535`).
    pub msgtype: Option<u16>,
    /// Message payload bytes (`msgdata`, range/enum: `0..256 bytes`).
    pub msgdata: Option<Vec<u8>>,
}

impl<'a> LifxSpec {
    /// Applies a single parsed `lifx` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("origin", FieldVal::U64(v)) => {
                self.origin = Some(u8::try_from(*v).map_err(|_| "origin out of range")?);
            }
            ("tagged", FieldVal::Bool(v)) => self.tagged = Some(*v),
            ("tagged", FieldVal::Flag) => self.tagged = Some(true),
            ("addressable", FieldVal::Bool(v)) => self.addressable = Some(*v),
            ("addressable", FieldVal::Flag) => self.addressable = Some(true),
            ("protocol", FieldVal::U64(v)) => {
                self.protocol = Some(u16::try_from(*v).map_err(|_| "protocol out of range")?);
            }
            ("source", FieldVal::U64(v)) => {
                self.source = Some(u32::try_from(*v).map_err(|_| "source out of range")?);
            }
            ("target", FieldVal::Bytes(v)) => self.target = Some(v.clone()),
            ("resreq", FieldVal::Bool(v)) => self.resreq = Some(*v),
            ("resreq", FieldVal::Flag) => self.resreq = Some(true),
            ("ackreq", FieldVal::Bool(v)) => self.ackreq = Some(*v),
            ("ackreq", FieldVal::Flag) => self.ackreq = Some(true),
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msgdata", FieldVal::Bytes(v)) => self.msgdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

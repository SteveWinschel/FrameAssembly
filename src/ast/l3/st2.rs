//! Internet Stream Protocol Version 2 (ST2) (`st2`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1819 (IANA 5). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Internet Stream Protocol Version 2 (ST2) (`st2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct St2Spec {
    /// ST2 protocol version (2) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// ST2 message type (0=data, 1+=SCMP control) (`stype`, range/enum: `0..15`).
    pub stype: Option<u8>,
    /// Packet discard/forwarding priority (`priority`, range/enum: `0..255`).
    pub priority: Option<u8>,
    /// ST2 packet length in octets (`totlen`, range/enum: `12..65535`).
    pub totlen: Option<u16>,
    /// Globally unique stream identifier (`sid`, range/enum: `0..4294967295`).
    pub sid: Option<u32>,
    /// Header checksum (`hdrcksum`, range/enum: `0..4294967295`).
    pub hdrcksum: Option<u32>,
}

impl<'a> St2Spec {
    /// Applies a single parsed `st2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("stype", FieldVal::U64(v)) => {
                self.stype = Some(u8::try_from(*v).map_err(|_| "stype out of range")?);
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?);
            }
            ("totlen", FieldVal::U64(v)) => {
                self.totlen = Some(u16::try_from(*v).map_err(|_| "totlen out of range")?);
            }
            ("sid", FieldVal::U64(v)) => {
                self.sid = Some(u32::try_from(*v).map_err(|_| "sid out of range")?);
            }
            ("hdrcksum", FieldVal::U64(v)) => {
                self.hdrcksum = Some(u32::try_from(*v).map_err(|_| "hdrcksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

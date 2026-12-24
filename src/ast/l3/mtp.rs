//! Multicast Transport Protocol (MTP) (`mtp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1301 (IANA 92). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Multicast Transport Protocol (MTP) (`mtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MtpSpec {
    /// MTP version (1) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Packet type (0=data, 1=nak, 2=empty, 3=join, 4=quit, 5=token, 6=status) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Packet type modifier (`modifier`, range/enum: `0..255`).
    pub modifier: Option<u8>,
    /// Subchannel number (`subchan`, range/enum: `0..255`).
    pub subchan: Option<u8>,
    /// Source connection identifier (`srcconn`, range/enum: `0..4294967295`).
    pub srcconn: Option<u32>,
    /// Destination connection identifier (`dstconn`, range/enum: `0..4294967295`).
    pub dstconn: Option<u32>,
    /// Message acceptance criteria (`accept`, range/enum: `0..4294967295`).
    pub accept: Option<u32>,
    /// Heartbeat interval in ms (`heartbeat`, range/enum: `0..4294967295`).
    pub heartbeat: Option<u32>,
    /// Flow control window in packets (`windowval`, range/enum: `0..65535`).
    pub windowval: Option<u16>,
    /// Data retention interval in heartbeats (`retention`, range/enum: `0..65535`).
    pub retention: Option<u16>,
}

impl<'a> MtpSpec {
    /// Applies a single parsed `mtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("modifier", FieldVal::U64(v)) => {
                self.modifier = Some(u8::try_from(*v).map_err(|_| "modifier out of range")?);
            }
            ("subchan", FieldVal::U64(v)) => {
                self.subchan = Some(u8::try_from(*v).map_err(|_| "subchan out of range")?);
            }
            ("srcconn", FieldVal::U64(v)) => {
                self.srcconn = Some(u32::try_from(*v).map_err(|_| "srcconn out of range")?);
            }
            ("dstconn", FieldVal::U64(v)) => {
                self.dstconn = Some(u32::try_from(*v).map_err(|_| "dstconn out of range")?);
            }
            ("accept", FieldVal::U64(v)) => {
                self.accept = Some(u32::try_from(*v).map_err(|_| "accept out of range")?);
            }
            ("heartbeat", FieldVal::U64(v)) => {
                self.heartbeat = Some(u32::try_from(*v).map_err(|_| "heartbeat out of range")?);
            }
            ("windowval", FieldVal::U64(v)) => {
                self.windowval = Some(u16::try_from(*v).map_err(|_| "windowval out of range")?);
            }
            ("retention", FieldVal::U64(v)) => {
                self.retention = Some(u16::try_from(*v).map_err(|_| "retention out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

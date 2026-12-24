//! MANET Generalized Packet Format (RFC 5498/5444) (`manet`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5498 / RFC 5444 (IANA 138, UDP 269). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MANET Generalized Packet Format (RFC 5498/5444) (`manet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManetSpec {
    /// RFC 5444 packet version (0) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Packet flags (0x8=PHASSEQNUM, 0x4=PHASTLV) (`pktflags`, range/enum: `0..15`).
    pub pktflags: Option<u8>,
    /// Packet sequence number (`pktseq`, range/enum: `0..65535`).
    pub pktseq: Option<u16>,
    /// Optional embedded RFC 5444 message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Optional packet/message TLV bytes (`tlvdata`, range/enum: `bytes`).
    pub tlvdata: Option<Vec<u8>>,
}

impl<'a> ManetSpec {
    /// Applies a single parsed `manet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("pktflags", FieldVal::U64(v)) => {
                self.pktflags = Some(u8::try_from(*v).map_err(|_| "pktflags out of range")?);
            }
            ("pktseq", FieldVal::U64(v)) => {
                self.pktseq = Some(u16::try_from(*v).map_err(|_| "pktseq out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("tlvdata", FieldVal::Bytes(v)) => self.tlvdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

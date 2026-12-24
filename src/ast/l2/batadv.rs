//! B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV) (`batadv`) Abstract Syntax Tree definitions.
//!
//! Standard: Open-Mesh batman-adv Packet Format v15 (Linux kernel). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV) (`batadv`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatadvSpec {
    /// BATADV packet type (0=IV_OGM, 1=BCAST, 64=UNICAST, ...) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Compatibility version (15 = current Linux) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Mesh TTL (`batttl`, range/enum: `0..255`).
    pub batttl: Option<u8>,
    /// OGM flags (direct link, not best next hop) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// OGM sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Originator MAC address (`orig`, range/enum: `MAC`).
    pub orig: Option<[u8; 6]>,
    /// Previous sender MAC address (`prevsender`, range/enum: `MAC`).
    pub prevsender: Option<[u8; 6]>,
    /// Reserved header byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// Transmission Quality (0..255) (`tq`, range/enum: `0..255`).
    pub tq: Option<u8>,
    /// TVLV length in bytes (`tvlvlen`, range/enum: `0..65535`).
    pub tvlvlen: Option<u16>,
    /// Shorthand for pkttype=0 (IV_OGM) (`ogm`, range/enum: `bool`).
    pub ogm: Option<bool>,
    /// Shorthand for pkttype=1 (BCAST) (`bcast`, range/enum: `bool`).
    pub bcast: Option<bool>,
    /// Shorthand for pkttype=64 (UNICAST) (`unicast`, range/enum: `bool`).
    pub unicast: Option<bool>,
}

impl<'a> BatadvSpec {
    /// Applies a single parsed `batadv` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("batttl", FieldVal::U64(v)) => {
                self.batttl = Some(u8::try_from(*v).map_err(|_| "batttl out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("orig", FieldVal::Mac(v)) => self.orig = Some(*v),
            ("prevsender", FieldVal::Mac(v)) => self.prevsender = Some(*v),
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("tq", FieldVal::U64(v)) => {
                self.tq = Some(u8::try_from(*v).map_err(|_| "tq out of range")?)
            }
            ("tvlvlen", FieldVal::U64(v)) => {
                self.tvlvlen = Some(u16::try_from(*v).map_err(|_| "tvlvlen out of range")?)
            }
            ("ogm", FieldVal::Bool(v)) => self.ogm = Some(*v),
            ("ogm", FieldVal::Flag) => self.ogm = Some(true),
            ("bcast", FieldVal::Bool(v)) => self.bcast = Some(*v),
            ("bcast", FieldVal::Flag) => self.bcast = Some(true),
            ("unicast", FieldVal::Bool(v)) => self.unicast = Some(*v),
            ("unicast", FieldVal::Flag) => self.unicast = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

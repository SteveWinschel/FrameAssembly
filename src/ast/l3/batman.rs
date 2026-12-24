//! B.A.T.M.A.N. Layer 3 Mesh Routing (`batman`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 (UDP 4305). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// B.A.T.M.A.N. Layer 3 Mesh Routing (`batman`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatmanSpec {
    /// BATMAN compatibility version (`version`, range/enum: `3..5`).
    pub version: Option<u8>,
    /// OGM flags (unidir, directlink) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Mesh TTL (`batttl`, range/enum: `0..255`).
    pub batttl: Option<u8>,
    /// Gateway class flags (`gwflags`, range/enum: `0..255`).
    pub gwflags: Option<u8>,
    /// Sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Gateway tunnel port (`gwport`, range/enum: `0..65535`).
    pub gwport: Option<u16>,
    /// Originator IP address (`orig`, range/enum: `IPv4`).
    pub orig: Option<IpAddr>,
    /// Previous originator/sender IP (`oldorig`, range/enum: `IPv4`).
    pub oldorig: Option<IpAddr>,
    /// Transmission Quality (0..255) (`tq`, range/enum: `0..255`).
    pub tq: Option<u8>,
    /// Number of HNA entries (`hnacount`, range/enum: `0..255`).
    pub hnacount: Option<u8>,
    /// Optional HNA network address (`hnaip`, range/enum: `IPv4`).
    pub hnaip: Option<IpAddr>,
    /// Optional HNA netmask length (`hnamask`, range/enum: `0..32`).
    pub hnamask: Option<u8>,
}

impl<'a> BatmanSpec {
    /// Applies a single parsed `batman` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("batttl", FieldVal::U64(v)) => {
                self.batttl = Some(u8::try_from(*v).map_err(|_| "batttl out of range")?)
            }
            ("gwflags", FieldVal::U64(v)) => {
                self.gwflags = Some(u8::try_from(*v).map_err(|_| "gwflags out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("gwport", FieldVal::U64(v)) => {
                self.gwport = Some(u16::try_from(*v).map_err(|_| "gwport out of range")?)
            }
            ("orig", FieldVal::Ip(v)) => self.orig = Some(*v),
            ("oldorig", FieldVal::Ip(v)) => self.oldorig = Some(*v),
            ("tq", FieldVal::U64(v)) => {
                self.tq = Some(u8::try_from(*v).map_err(|_| "tq out of range")?)
            }
            ("hnacount", FieldVal::U64(v)) => {
                self.hnacount = Some(u8::try_from(*v).map_err(|_| "hnacount out of range")?)
            }
            ("hnaip", FieldVal::Ip(v)) => self.hnaip = Some(*v),
            ("hnamask", FieldVal::U64(v)) => {
                self.hnamask = Some(u8::try_from(*v).map_err(|_| "hnamask out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Multicast Source Discovery Protocol (MSDP) (`msdp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3618. Layer: `L3` (`L3Tcp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Multicast Source Discovery Protocol (MSDP) (`msdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsdpSpec {
    /// TLV Type (1=SA, 2=SAReq, 3=SAResp, 4=Keepalive, 5=Notify, 6=Traceroute) (`msgtype`, range/enum: `1..6`).
    pub msgtype: Option<u8>,
    /// Shorthand for Source-Active (1) (`sa`, range/enum: `bool`).
    pub sa: Option<bool>,
    /// Shorthand for SA-Request (2) (`sareq`, range/enum: `bool`).
    pub sareq: Option<bool>,
    /// Shorthand for SA-Response (3) (`saresp`, range/enum: `bool`).
    pub saresp: Option<bool>,
    /// Shorthand for Keepalive (4) (`keepalive`, range/enum: `bool`).
    pub keepalive: Option<bool>,
    /// Shorthand for Notification (5) (`notify`, range/enum: `bool`).
    pub notify: Option<bool>,
    /// SA entry count (`entrycount`, range/enum: `0..255`).
    pub entrycount: Option<u8>,
    /// Originating RP IP address (`rpaddr`, range/enum: `IPv4`).
    pub rpaddr: Option<IpAddr>,
    /// SA source prefix length (`prefixlen`, range/enum: `0..32`).
    pub prefixlen: Option<u8>,
    /// Multicast group IPv4 address (`groupaddr`, range/enum: `IPv4`).
    pub groupaddr: Option<IpAddr>,
    /// Multicast source IPv4 address (`sourceaddr`, range/enum: `IPv4`).
    pub sourceaddr: Option<IpAddr>,
    /// Notification error code (`errcode`, range/enum: `0..255`).
    pub errcode: Option<u8>,
    /// Notification error subcode (`errsubcode`, range/enum: `0..255`).
    pub errsubcode: Option<u8>,
}

impl<'a> MsdpSpec {
    /// Applies a single parsed `msdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("sa", FieldVal::Bool(v)) => self.sa = Some(*v),
            ("sa", FieldVal::Flag) => self.sa = Some(true),
            ("sareq", FieldVal::Bool(v)) => self.sareq = Some(*v),
            ("sareq", FieldVal::Flag) => self.sareq = Some(true),
            ("saresp", FieldVal::Bool(v)) => self.saresp = Some(*v),
            ("saresp", FieldVal::Flag) => self.saresp = Some(true),
            ("keepalive", FieldVal::Bool(v)) => self.keepalive = Some(*v),
            ("keepalive", FieldVal::Flag) => self.keepalive = Some(true),
            ("notify", FieldVal::Bool(v)) => self.notify = Some(*v),
            ("notify", FieldVal::Flag) => self.notify = Some(true),
            ("entrycount", FieldVal::U64(v)) => {
                self.entrycount = Some(u8::try_from(*v).map_err(|_| "entrycount out of range")?)
            }
            ("rpaddr", FieldVal::Ip(v)) => self.rpaddr = Some(*v),
            ("prefixlen", FieldVal::U64(v)) => {
                self.prefixlen = Some(u8::try_from(*v).map_err(|_| "prefixlen out of range")?)
            }
            ("groupaddr", FieldVal::Ip(v)) => self.groupaddr = Some(*v),
            ("sourceaddr", FieldVal::Ip(v)) => self.sourceaddr = Some(*v),
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u8::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("errsubcode", FieldVal::U64(v)) => {
                self.errsubcode = Some(u8::try_from(*v).map_err(|_| "errsubcode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Apache Tribes Heartbeat Protocol (`ath`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Tomcat Tribes Group Communication Membership Multicast (UDP 45564). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Apache Tribes Heartbeat Protocol (`ath`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AthSpec<'a> {
    /// Member alive time in milliseconds (`alivetime`, range/enum: `0..18446744073709551615`).
    pub alivetime: Option<u64>,
    /// Member TCP receiver port (`memberport`, range/enum: `0..65535`).
    pub memberport: Option<u32>,
    /// Member TLS receiver port (`secureport`, range/enum: `0..65535`).
    pub secureport: Option<u32>,
    /// Member IPv4 address (4-byte host field) (`hostip`, range/enum: `ipv4`).
    pub hostip: Option<IpAddr>,
    /// Optional Tribes command string (`commandstr`, range/enum: `utf8`).
    pub commandstr: Option<&'a str>,
    /// Cluster membership domain string (`domainstr`, range/enum: `utf8`).
    pub domainstr: Option<&'a str>,
    /// 16-byte member UUID (`uniqueid`, range/enum: `16-byte hex`).
    pub uniqueid: Option<Vec<u8>>,
    /// Optional trailing member payload bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
    /// Explicit override for member byte length (`memberlen`, range/enum: `45..65535`).
    pub memberlen: Option<u32>,
    /// Omit/corrupt TRIBES-E trailer for negative testing (`badend`, range/enum: `bool`).
    pub badend: bool,
}

impl<'a> AthSpec<'a> {
    /// Applies a single parsed `ath` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("alivetime", FieldVal::U64(v)) => self.alivetime = Some(*v),
            ("memberport", FieldVal::U64(v)) => {
                self.memberport = Some(u32::try_from(*v).map_err(|_| "memberport out of range")?)
            }
            ("secureport", FieldVal::U64(v)) => {
                self.secureport = Some(u32::try_from(*v).map_err(|_| "secureport out of range")?)
            }
            ("hostip", FieldVal::Ip(v)) => self.hostip = Some(*v),
            ("commandstr", FieldVal::Str(v)) => self.commandstr = Some(*v),
            ("domainstr", FieldVal::Str(v)) => self.domainstr = Some(*v),
            ("uniqueid", FieldVal::Bytes(v)) => self.uniqueid = Some(v.clone()),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            ("memberlen", FieldVal::U64(v)) => {
                self.memberlen = Some(u32::try_from(*v).map_err(|_| "memberlen out of range")?)
            }
            ("badend", FieldVal::Flag) => self.badend = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

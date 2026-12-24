//! MikroTik Neighbor Discovery Protocol (MNDP) (`mndp`) Abstract Syntax Tree definitions.
//!
//! Standard: MikroTik MNDP Specification (UDP 5678). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// MikroTik Neighbor Discovery Protocol (MNDP) (`mndp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MndpSpec<'a> {
    /// MNDP TTL field (`ttlval`, range/enum: `0..65535`).
    pub ttlval: Option<u16>,
    /// Packet sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// MAC-Address TLV (type 1) (`macaddr`, range/enum: `MAC`).
    pub macaddr: Option<[u8; 6]>,
    /// Identity TLV (type 5) (`identity`, range/enum: `UTF-8`).
    pub identity: Option<&'a str>,
    /// Version TLV (type 7) (`versionstr`, range/enum: `UTF-8`).
    pub versionstr: Option<&'a str>,
    /// Platform TLV (type 8) (`platform`, range/enum: `UTF-8`).
    pub platform: Option<&'a str>,
    /// Uptime TLV (type 10, seconds) (`uptime`, range/enum: `0..4294967295`).
    pub uptime: Option<u32>,
    /// Software-ID TLV (type 11) (`softid`, range/enum: `UTF-8`).
    pub softid: Option<&'a str>,
    /// Board TLV (type 12) (`board`, range/enum: `UTF-8`).
    pub board: Option<&'a str>,
    /// Interface-name TLV (type 16) (`iface`, range/enum: `UTF-8`).
    pub iface: Option<&'a str>,
    /// IPv6-Address TLV (type 15) (`ipv6addr`, range/enum: `IPv6`).
    pub ipv6addr: Option<IpAddr>,
}

impl<'a> MndpSpec<'a> {
    /// Applies a single parsed `mndp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ttlval", FieldVal::U64(v)) => {
                self.ttlval = Some(u16::try_from(*v).map_err(|_| "ttlval out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("macaddr", FieldVal::Mac(v)) => self.macaddr = Some(*v),
            ("identity", FieldVal::Str(v)) => self.identity = Some(*v),
            ("versionstr", FieldVal::Str(v)) => self.versionstr = Some(*v),
            ("platform", FieldVal::Str(v)) => self.platform = Some(*v),
            ("uptime", FieldVal::U64(v)) => {
                self.uptime = Some(u32::try_from(*v).map_err(|_| "uptime out of range")?)
            }
            ("softid", FieldVal::Str(v)) => self.softid = Some(*v),
            ("board", FieldVal::Str(v)) => self.board = Some(*v),
            ("iface", FieldVal::Str(v)) => self.iface = Some(*v),
            ("ipv6addr", FieldVal::Ip(v)) => self.ipv6addr = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Alteon Transparent Proxy Cache Protocol (TPCP) (`tpcp`) Abstract Syntax Tree definitions.
//!
//! Standard: Alteon WebSystems / Radware TPCP (UDP 3121). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Alteon Transparent Proxy Cache Protocol (TPCP) (`tpcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TpcpSpec {
    /// TPCP version byte (1 or 2) (`tpcpver`, range/enum: `1..=2`).
    pub tpcpver: Option<u8>,
    /// Message type (1=Request, 2=Reply, 3=Add-Filter) (`tpcptype`, range/enum: `1..=3`).
    pub tpcptype: Option<u8>,
    /// TPCP flags word (`flags`, range/enum: `0..=65535`).
    pub flags: Option<u16>,
    /// Client identifier (v2/v1 upper halfword) (`ident`, range/enum: `0..=65535`).
    pub ident: Option<u16>,
    /// Client source TCP port (`cliport`, range/enum: `0..=65535`).
    pub cliport: Option<u16>,
    /// Client source IPv4 address (`cliip`, range/enum: `IPv4 address`).
    pub cliip: Option<IpAddr>,
    /// Target server IPv4 address (`srvip`, range/enum: `IPv4 address`).
    pub srvip: Option<IpAddr>,
    /// Optional v2 server port (`srvport`, range/enum: `0..=65535`).
    pub srvport: Option<u16>,
    /// Optional v2 virtual port (`vport`, range/enum: `0..=65535`).
    pub vport: Option<u16>,
    /// Optional trailing bytes (`bodyhex`, range/enum: `0..256 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> TpcpSpec {
    /// Applies a single parsed `tpcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tpcpver", FieldVal::U64(v)) => {
                self.tpcpver = Some(u8::try_from(*v).map_err(|_| "tpcpver out of range")?)
            }
            ("tpcptype", FieldVal::U64(v)) => {
                self.tpcptype = Some(u8::try_from(*v).map_err(|_| "tpcptype out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u16::try_from(*v).map_err(|_| "ident out of range")?)
            }
            ("cliport", FieldVal::U64(v)) => {
                self.cliport = Some(u16::try_from(*v).map_err(|_| "cliport out of range")?)
            }
            ("cliip", FieldVal::Ip(v)) => self.cliip = Some(*v),
            ("srvip", FieldVal::Ip(v)) => self.srvip = Some(*v),
            ("srvport", FieldVal::U64(v)) => {
                self.srvport = Some(u16::try_from(*v).map_err(|_| "srvport out of range")?)
            }
            ("vport", FieldVal::U64(v)) => {
                self.vport = Some(u16::try_from(*v).map_err(|_| "vport out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Quagga / FRRouting Zebra Protocol (ZAPI) (`zebra`) Abstract Syntax Tree definitions.
//!
//! Standard: Quagga / FRRouting ZAPI IPC Wire Protocol (TCP 2600). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Quagga / FRRouting Zebra Protocol (ZAPI) (`zebra`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZebraSpec<'a> {
    /// ZAPI header version (2=Quagga v2, 3=v3, 4=FRR v4+) (`zapiver`, range/enum: `0..6`).
    pub zapiver: Option<u8>,
    /// Header marker byte (0xff for v2+, 0xfe legacy) (`zapimarker`, range/enum: `0xfe|0xff`).
    pub zapimarker: Option<u8>,
    /// ZAPI command code (1=INTERFACE_ADD, 7=IPV4_ROUTE_ADD, 9=IPV6_ROUTE_ADD, 11=REDISTRIBUTE_ADD, 19=HELLO) (`zapicmd`, range/enum: `0..120`).
    pub zapicmd: Option<u16>,
    /// VRF ID (for v3+ header) (`vrfid`, range/enum: `0..65535`).
    pub vrfid: Option<u16>,
    /// Route source type (0=system, 2=connected, 3=static, 6=ospf, 9=bgp) (`routetype`, range/enum: `0..20`).
    pub routetype: Option<u8>,
    /// Route flags byte (`routeflags`, range/enum: `0..255`).
    pub routeflags: Option<u8>,
    /// IPv4 route prefix (`prefix4`, range/enum: `ipv4`).
    pub prefix4: Option<IpAddr>,
    /// IPv4/IPv6 prefix length (`prefixlen`, range/enum: `0..32`).
    pub prefixlen: Option<u8>,
    /// IPv4 nexthop address (`nexthop4`, range/enum: `ipv4`).
    pub nexthop4: Option<IpAddr>,
    /// Interface index (`ifindex`, range/enum: `0..4294967295`).
    pub ifindex: Option<u32>,
    /// Interface name (20-byte fixed field in INTERFACE_ADD) (`ifname`, range/enum: `utf8`).
    pub ifname: Option<&'a str>,
    /// Route metric (`metric`, range/enum: `0..4294967295`).
    pub metric: Option<u32>,
    /// Administrative distance (`distance`, range/enum: `0..255`).
    pub distance: Option<u8>,
    /// Explicit override for ZAPI message length (`zapilen`, range/enum: `6..65535`).
    pub zapilen: Option<u16>,
}

impl<'a> ZebraSpec<'a> {
    /// Applies a single parsed `zebra` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("zapiver", FieldVal::U64(v)) => {
                self.zapiver = Some(u8::try_from(*v).map_err(|_| "zapiver out of range")?)
            }
            ("zapimarker", FieldVal::U64(v)) => {
                self.zapimarker = Some(u8::try_from(*v).map_err(|_| "zapimarker out of range")?)
            }
            ("zapicmd", FieldVal::U64(v)) => {
                self.zapicmd = Some(u16::try_from(*v).map_err(|_| "zapicmd out of range")?)
            }
            ("vrfid", FieldVal::U64(v)) => {
                self.vrfid = Some(u16::try_from(*v).map_err(|_| "vrfid out of range")?)
            }
            ("routetype", FieldVal::U64(v)) => {
                self.routetype = Some(u8::try_from(*v).map_err(|_| "routetype out of range")?)
            }
            ("routeflags", FieldVal::U64(v)) => {
                self.routeflags = Some(u8::try_from(*v).map_err(|_| "routeflags out of range")?)
            }
            ("prefix4", FieldVal::Ip(v)) => self.prefix4 = Some(*v),
            ("prefixlen", FieldVal::U64(v)) => {
                self.prefixlen = Some(u8::try_from(*v).map_err(|_| "prefixlen out of range")?)
            }
            ("nexthop4", FieldVal::Ip(v)) => self.nexthop4 = Some(*v),
            ("ifindex", FieldVal::U64(v)) => {
                self.ifindex = Some(u32::try_from(*v).map_err(|_| "ifindex out of range")?)
            }
            ("ifname", FieldVal::Str(v)) => self.ifname = Some(*v),
            ("metric", FieldVal::U64(v)) => {
                self.metric = Some(u32::try_from(*v).map_err(|_| "metric out of range")?)
            }
            ("distance", FieldVal::U64(v)) => {
                self.distance = Some(u8::try_from(*v).map_err(|_| "distance out of range")?)
            }
            ("zapilen", FieldVal::U64(v)) => {
                self.zapilen = Some(u16::try_from(*v).map_err(|_| "zapilen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

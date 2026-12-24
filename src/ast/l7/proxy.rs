//! HAProxy PROXY Protocol (v1/v2) (`proxy`) Abstract Syntax Tree definitions.
//!
//! Standard: HAProxy PROXY Protocol Specification v1 & v2 (haproxy.org/download/2.8/doc/proxy-protocol.txt). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use core::net::{IpAddr, Ipv4Addr};

/// HAProxy PROXY Protocol (v1/v2) (`proxy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxySpec {
    /// PROXY protocol version (1=text, 2=binary) (`version`, range/enum: `1|2`).
    pub version: Option<u8>,
    /// v2 command (0=LOCAL, 1=PROXY) (`command`, range/enum: `0|1`).
    pub command: Option<u8>,
    /// Address family (1=AF_INET, 2=AF_INET6, 3=AF_UNIX) (`family`, range/enum: `0..3`).
    pub family: Option<u8>,
    /// Transport protocol (1=STREAM/TCP, 2=DGRAM/UDP) (`proto`, range/enum: `0..2`).
    pub proto: Option<u8>,
    /// Proxied client source IP (`srcip`, range/enum: `IPv4/IPv6`).
    pub srcip: Option<Ipv4Addr>,
    /// Proxied server destination IP (`dstip`, range/enum: `IPv4/IPv6`).
    pub dstip: Option<Ipv4Addr>,
    /// Proxied client source port (`srcportnum`, range/enum: `0..65535`).
    pub srcportnum: Option<u16>,
    /// Proxied server destination port (`dstportnum`, range/enum: `0..65535`).
    pub dstportnum: Option<u16>,
    /// v2 address block length (`length`, range/enum: `0..65535`).
    pub length: Option<u16>,
}

impl<'a> ProxySpec {
    /// Applies a single parsed `proxy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("family", FieldVal::U64(v)) => {
                self.family = Some(u8::try_from(*v).map_err(|_| "family out of range")?);
            }
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            ("srcip", FieldVal::Ip(IpAddr::V4(v))) => self.srcip = Some(*v),
            ("dstip", FieldVal::Ip(IpAddr::V4(v))) => self.dstip = Some(*v),
            ("srcportnum", FieldVal::U64(v)) => {
                self.srcportnum = Some(u16::try_from(*v).map_err(|_| "srcportnum out of range")?);
            }
            ("dstportnum", FieldVal::U64(v)) => {
                self.dstportnum = Some(u16::try_from(*v).map_err(|_| "dstportnum out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

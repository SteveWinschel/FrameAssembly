//! IPv6 Routing Header (Non-SRv6 Types 0/2/3) (`ipv6route`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8200 §4.4 / RFC 6275 / RFC 6554. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// IPv6 Routing Header (Non-SRv6 Types 0/2/3) (`ipv6route`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ipv6routeSpec {
    /// Next header protocol number (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Header extension length in 8-octet units minus 1 (`hdrextlen`, range/enum: `0..255`).
    pub hdrextlen: Option<u8>,
    /// Routing type (0=Source Route, 2=MIPv6, 3=RPL SRH) (`rtype`, range/enum: `0..3,5..255`).
    pub rtype: Option<u8>,
    /// Segments remaining to visit (`segleft`, range/enum: `0..255`).
    pub segleft: Option<u8>,
    /// Type-specific header reserved/CMPI/CMPE/pad field (`reserved`, range/enum: `0..4294967295`).
    pub reserved: Option<u32>,
    /// First hop IPv6 address (`addr`, range/enum: `ipv6`).
    pub addr: Option<IpAddr>,
}

impl<'a> Ipv6routeSpec {
    /// Applies a single parsed `ipv6route` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("hdrextlen", FieldVal::U64(v)) => {
                self.hdrextlen = Some(u8::try_from(*v).map_err(|_| "hdrextlen out of range")?);
            }
            ("rtype", FieldVal::U64(v)) => {
                self.rtype = Some(u8::try_from(*v).map_err(|_| "rtype out of range")?);
            }
            ("segleft", FieldVal::U64(v)) => {
                self.segleft = Some(u8::try_from(*v).map_err(|_| "segleft out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u32::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("addr", FieldVal::Ip(v)) => self.addr = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

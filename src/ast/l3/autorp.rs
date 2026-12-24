//! Cisco PIM Auto-RP (`autorp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco Auto-RP (IANA UDP 496 pim-rp-disc). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Cisco PIM Auto-RP (`autorp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutorpSpec {
    /// Auto-RP version (1) (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// Message type (1=RP-Announce, 2=RP-Discovery) (`msgtype`, range/enum: `1..2`).
    pub msgtype: Option<u8>,
    /// Shorthand for RP-Announce (1) (`announce`, range/enum: `bool`).
    pub announce: Option<bool>,
    /// Shorthand for RP-Discovery (2) (`discovery`, range/enum: `bool`).
    pub discovery: Option<bool>,
    /// Number of RP entries (`rpcount`, range/enum: `0..255`).
    pub rpcount: Option<u8>,
    /// Hold time in seconds (`holdtime`, range/enum: `0..65535`).
    pub holdtime: Option<u16>,
    /// Rendezvous Point IP address (`rpaddr`, range/enum: `IPv4`).
    pub rpaddr: Option<IpAddr>,
    /// PIM version supported by RP (`pimver`, range/enum: `0..3`).
    pub pimver: Option<u8>,
    /// Negative group prefix flag (`negative`, range/enum: `bool`).
    pub negative: Option<bool>,
    /// Group prefix mask length (`prefixlen`, range/enum: `0..32`).
    pub prefixlen: Option<u8>,
    /// Group prefix address (`groupaddr`, range/enum: `IPv4`).
    pub groupaddr: Option<IpAddr>,
}

impl<'a> AutorpSpec {
    /// Applies a single parsed `autorp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("announce", FieldVal::Bool(v)) => self.announce = Some(*v),
            ("announce", FieldVal::Flag) => self.announce = Some(true),
            ("discovery", FieldVal::Bool(v)) => self.discovery = Some(*v),
            ("discovery", FieldVal::Flag) => self.discovery = Some(true),
            ("rpcount", FieldVal::U64(v)) => {
                self.rpcount = Some(u8::try_from(*v).map_err(|_| "rpcount out of range")?)
            }
            ("holdtime", FieldVal::U64(v)) => {
                self.holdtime = Some(u16::try_from(*v).map_err(|_| "holdtime out of range")?)
            }
            ("rpaddr", FieldVal::Ip(v)) => self.rpaddr = Some(*v),
            ("pimver", FieldVal::U64(v)) => {
                self.pimver = Some(u8::try_from(*v).map_err(|_| "pimver out of range")?)
            }
            ("negative", FieldVal::Bool(v)) => self.negative = Some(*v),
            ("negative", FieldVal::Flag) => self.negative = Some(true),
            ("prefixlen", FieldVal::U64(v)) => {
                self.prefixlen = Some(u8::try_from(*v).map_err(|_| "prefixlen out of range")?)
            }
            ("groupaddr", FieldVal::Ip(v)) => self.groupaddr = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

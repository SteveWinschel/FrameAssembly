//! Cisco Interior Gateway Routing Protocol (IGRP) (`igrp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco IGRP Specification (IANA IP Proto 9). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Cisco Interior Gateway Routing Protocol (IGRP) (`igrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IgrpSpec {
    /// IGRP version (1) (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// Opcode (1=Update, 2=Request) (`opcode`, range/enum: `1..2`).
    pub opcode: Option<u8>,
    /// Shorthand for opcode=1 (`update`, range/enum: `bool`).
    pub update: Option<bool>,
    /// Shorthand for opcode=2 (`request`, range/enum: `bool`).
    pub request: Option<bool>,
    /// Update edition number (`edition`, range/enum: `0..255`).
    pub edition: Option<u8>,
    /// Autonomous System number (`asn`, range/enum: `0..65535`).
    pub asn: Option<u16>,
    /// Count of interior routes (`interior`, range/enum: `0..65535`).
    pub interior: Option<u16>,
    /// Count of system routes (`system`, range/enum: `0..65535`).
    pub system: Option<u16>,
    /// Count of exterior routes (`exterior`, range/enum: `0..65535`).
    pub exterior: Option<u16>,
    /// RFC 1071 ones-complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Optional advertised route prefix (`routeip`, range/enum: `IPv4`).
    pub routeip: Option<IpAddr>,
    /// 24-bit route delay metric (`delay`, range/enum: `0..16777215`).
    pub delay: Option<u32>,
    /// 24-bit inverse bandwidth metric (`bandwidth`, range/enum: `0..16777215`).
    pub bandwidth: Option<u32>,
    /// Route reliability (255=100%) (`reliability`, range/enum: `0..255`).
    pub reliability: Option<u8>,
}

impl<'a> IgrpSpec {
    /// Applies a single parsed `igrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("update", FieldVal::Bool(v)) => self.update = Some(*v),
            ("update", FieldVal::Flag) => self.update = Some(true),
            ("request", FieldVal::Bool(v)) => self.request = Some(*v),
            ("request", FieldVal::Flag) => self.request = Some(true),
            ("edition", FieldVal::U64(v)) => {
                self.edition = Some(u8::try_from(*v).map_err(|_| "edition out of range")?)
            }
            ("asn", FieldVal::U64(v)) => {
                self.asn = Some(u16::try_from(*v).map_err(|_| "asn out of range")?)
            }
            ("interior", FieldVal::U64(v)) => {
                self.interior = Some(u16::try_from(*v).map_err(|_| "interior out of range")?)
            }
            ("system", FieldVal::U64(v)) => {
                self.system = Some(u16::try_from(*v).map_err(|_| "system out of range")?)
            }
            ("exterior", FieldVal::U64(v)) => {
                self.exterior = Some(u16::try_from(*v).map_err(|_| "exterior out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("routeip", FieldVal::Ip(v)) => self.routeip = Some(*v),
            ("delay", FieldVal::U64(v)) => {
                self.delay = Some(u32::try_from(*v).map_err(|_| "delay out of range")?)
            }
            ("bandwidth", FieldVal::U64(v)) => {
                self.bandwidth = Some(u32::try_from(*v).map_err(|_| "bandwidth out of range")?)
            }
            ("reliability", FieldVal::U64(v)) => {
                self.reliability = Some(u8::try_from(*v).map_err(|_| "reliability out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

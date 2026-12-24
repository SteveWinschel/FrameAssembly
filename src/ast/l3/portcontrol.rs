//! Port Control Protocol & NAT-PMP (PCP / NAT-PMP) (`portcontrol`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6887 (PCP v2) / RFC 6886 (NAT-PMP v0). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Port Control Protocol & NAT-PMP (PCP / NAT-PMP) (`portcontrol`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortcontrolSpec {
    /// Version (0=NAT-PMP, 2=PCP) (`version`, range/enum: `0..2`).
    pub version: Option<u8>,
    /// Response (R) bit (`response`, range/enum: `bool`).
    pub response: Option<bool>,
    /// Opcode (0=ANNOUNCE, 1=MAP, 2=PEER) (`opcode`, range/enum: `0..127`).
    pub opcode: Option<u8>,
    /// Shorthand for ANNOUNCE (0) (`announce`, range/enum: `bool`).
    pub announce: Option<bool>,
    /// Shorthand for MAP (1) (`map`, range/enum: `bool`).
    pub map: Option<bool>,
    /// Shorthand for PEER (2) (`peer`, range/enum: `bool`).
    pub peer: Option<bool>,
    /// Response result code (0=SUCCESS) (`resultcode`, range/enum: `0..255`).
    pub resultcode: Option<u8>,
    /// Mapping lifetime (seconds) (`lifetime`, range/enum: `0..4294967295`).
    pub lifetime: Option<u32>,
    /// PCP client IP (IPv4-mapped IPv6) (`clientip`, range/enum: `IPv4/IPv6`).
    pub clientip: Option<IpAddr>,
    /// Mapping nonce for MAP/PEER (`nonce`, range/enum: `12 bytes`).
    pub nonce: Option<Vec<u8>>,
    /// Mapped IP protocol number (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
    /// Internal port (`intport`, range/enum: `0..65535`).
    pub intport: Option<u16>,
    /// Suggested/assigned external port (`extport`, range/enum: `0..65535`).
    pub extport: Option<u16>,
    /// Suggested/assigned external IP (`extip`, range/enum: `IPv4/IPv6`).
    pub extip: Option<IpAddr>,
}

impl<'a> PortcontrolSpec {
    /// Applies a single parsed `portcontrol` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("announce", FieldVal::Bool(v)) => self.announce = Some(*v),
            ("announce", FieldVal::Flag) => self.announce = Some(true),
            ("map", FieldVal::Bool(v)) => self.map = Some(*v),
            ("map", FieldVal::Flag) => self.map = Some(true),
            ("peer", FieldVal::Bool(v)) => self.peer = Some(*v),
            ("peer", FieldVal::Flag) => self.peer = Some(true),
            ("resultcode", FieldVal::U64(v)) => {
                self.resultcode = Some(u8::try_from(*v).map_err(|_| "resultcode out of range")?)
            }
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u32::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            ("clientip", FieldVal::Ip(v)) => self.clientip = Some(*v),
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?)
            }
            ("intport", FieldVal::U64(v)) => {
                self.intport = Some(u16::try_from(*v).map_err(|_| "intport out of range")?)
            }
            ("extport", FieldVal::U64(v)) => {
                self.extport = Some(u16::try_from(*v).map_err(|_| "extport out of range")?)
            }
            ("extip", FieldVal::Ip(v)) => self.extip = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

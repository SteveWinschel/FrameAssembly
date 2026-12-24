//! Foundry / Brocade Discovery Protocol (FDP) (`fdp`) Abstract Syntax Tree definitions.
//!
//! Standard: Foundry / Brocade FDP (SNAP 00:E0:52 PID 0x2000). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Foundry / Brocade Discovery Protocol (FDP) (`fdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FdpSpec<'a> {
    /// FDP version (1) (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// Holdtime/TTL in seconds (`holdtime`, range/enum: `0..255`).
    pub holdtime: Option<u8>,
    /// RFC 1071 ones-complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Optional Device ID TLV (0x0001) (`deviceid`, range/enum: `ASCII`).
    pub deviceid: Option<&'a str>,
    /// Optional Address TLV (0x0002) (`ipaddr`, range/enum: `IPv4`).
    pub ipaddr: Option<IpAddr>,
    /// Optional Port ID TLV (0x0003) (`portid`, range/enum: `ASCII`).
    pub portid: Option<&'a str>,
    /// Optional Capabilities TLV (0x0004) (`capability`, range/enum: `0..4294967295`).
    pub capability: Option<u32>,
    /// Optional Software Version TLV (0x0005) (`software`, range/enum: `ASCII`).
    pub software: Option<&'a str>,
    /// Optional Platform TLV (0x0006) (`platform`, range/enum: `ASCII`).
    pub platform: Option<&'a str>,
    /// Optional Native VLAN TLV (`vlanid`, range/enum: `0..4095`).
    pub vlanid: Option<u16>,
}

impl<'a> FdpSpec<'a> {
    /// Applies a single parsed `fdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("holdtime", FieldVal::U64(v)) => {
                self.holdtime = Some(u8::try_from(*v).map_err(|_| "holdtime out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("deviceid", FieldVal::Str(v)) => self.deviceid = Some(*v),
            ("ipaddr", FieldVal::Ip(v)) => self.ipaddr = Some(*v),
            ("portid", FieldVal::Str(v)) => self.portid = Some(*v),
            ("capability", FieldVal::U64(v)) => {
                self.capability = Some(u32::try_from(*v).map_err(|_| "capability out of range")?)
            }
            ("software", FieldVal::Str(v)) => self.software = Some(*v),
            ("platform", FieldVal::Str(v)) => self.platform = Some(*v),
            ("vlanid", FieldVal::U64(v)) => {
                self.vlanid = Some(u16::try_from(*v).map_err(|_| "vlanid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

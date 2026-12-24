//! Linux IPVS Sync Daemon (`ipvs`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux Netfilter IPVS Sync v0/v1. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Linux IPVS Sync Daemon (`ipvs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpvsSpec {
    /// Synchronization ID (`syncid`, range/enum: `0..255`).
    pub syncid: Option<u8>,
    /// IPVS sync message version (0 or 1) (`version`, range/enum: `0..1`).
    pub version: Option<u8>,
    /// Number of connection entries (`nrconns`, range/enum: `0..255`).
    pub nrconns: Option<u8>,
    /// Include an IPv4 connection sync entry (`v4entry`, range/enum: `bool`).
    pub v4entry: bool,
    /// Connection entry client IP (`clientip`, range/enum: `IPv4`).
    pub clientip: Option<IpAddr>,
    /// Connection entry virtual IP (`vip`, range/enum: `IPv4`).
    pub vip: Option<IpAddr>,
    /// Connection entry real-server IP (`rip`, range/enum: `IPv4`).
    pub rip: Option<IpAddr>,
    /// Virtual service port (`vport`, range/enum: `0..65535`).
    pub vport: Option<u16>,
    /// Real server port (`rport`, range/enum: `0..65535`).
    pub rport: Option<u16>,
    /// Entry IP protocol (6=TCP, 17=UDP) (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
    /// Entry connection state (`state`, range/enum: `0..65535`).
    pub state: Option<u16>,
}

impl<'a> IpvsSpec {
    /// Applies a single parsed `ipvs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("syncid", FieldVal::U64(v)) => {
                self.syncid = Some(u8::try_from(*v).map_err(|_| "syncid out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("nrconns", FieldVal::U64(v)) => {
                self.nrconns = Some(u8::try_from(*v).map_err(|_| "nrconns out of range")?)
            }
            ("v4entry", FieldVal::Flag) => self.v4entry = true,
            ("clientip", FieldVal::Ip(v)) => self.clientip = Some(*v),
            ("vip", FieldVal::Ip(v)) => self.vip = Some(*v),
            ("rip", FieldVal::Ip(v)) => self.rip = Some(*v),
            ("vport", FieldVal::U64(v)) => {
                self.vport = Some(u16::try_from(*v).map_err(|_| "vport out of range")?)
            }
            ("rport", FieldVal::U64(v)) => {
                self.rport = Some(u16::try_from(*v).map_err(|_| "rport out of range")?)
            }
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?)
            }
            ("state", FieldVal::U64(v)) => {
                self.state = Some(u16::try_from(*v).map_err(|_| "state out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

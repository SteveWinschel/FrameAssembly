//! H3C/Huawei UserLog Telemetry (`userlog`) Abstract Syntax Tree definitions.
//!
//! Standard: H3C/Huawei UserLog binary NAT/flow export (Wireshark packet-userlog.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// H3C/Huawei UserLog Telemetry (`userlog`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserlogSpec {
    /// UserLog format version (`version`, range/enum: `1|3`).
    pub version: Option<u8>,
    /// Log type (1=NAT, 2=Flow, 3=URL, 4=Session) (`logtype`, range/enum: `1..4`).
    pub logtype: Option<u8>,
    /// Number of log entries (`count`, range/enum: `0..255`).
    pub count: Option<u16>,
    /// Unix timestamp (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Logged IP protocol (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
    /// Logged source IP (`srcip`, range/enum: `IPv4`).
    pub srcip: Option<Ipv4Addr>,
    /// Logged destination IP (`dstip`, range/enum: `IPv4`).
    pub dstip: Option<Ipv4Addr>,
    /// Remaining entry bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> UserlogSpec {
    /// Applies a single parsed `userlog` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("logtype", FieldVal::U64(v)) => {
                self.logtype = Some(u8::try_from(*v).map_err(|_| "logtype out of range")?);
            }
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u16::try_from(*v).map_err(|_| "count out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            ("srcip", FieldVal::Ip(IpAddr::V4(v))) => self.srcip = Some(*v),
            ("dstip", FieldVal::Ip(IpAddr::V4(v))) => self.dstip = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

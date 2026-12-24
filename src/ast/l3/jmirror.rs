//! Juniper Packet Mirror (JMIRROR) (`jmirror`) Abstract Syntax Tree definitions.
//!
//! Standard: Juniper JUNOS Dynamic Flow Capture / JMIRROR (UDP 30030). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Juniper Packet Mirror (JMIRROR) (`jmirror`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JmirrorSpec {
    /// 32-bit Lawful/Mirror Intercept ID (`interceptid`, range/enum: `0..4294967295`).
    pub interceptid: Option<u32>,
    /// 32-bit Mirror Session ID (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Mirrored IPv4 source address (`innersrcip`, range/enum: `IPv4`).
    pub innersrcip: Option<IpAddr>,
    /// Mirrored IPv4 destination address (`innerdstip`, range/enum: `IPv4`).
    pub innerdstip: Option<IpAddr>,
    /// Mirrored IP protocol (`innerproto`, range/enum: `0..255`).
    pub innerproto: Option<u8>,
    /// Mirrored L4 source port (`innersport`, range/enum: `0..65535`).
    pub innersport: Option<u16>,
    /// Mirrored L4 destination port (`innerdport`, range/enum: `0..65535`).
    pub innerdport: Option<u16>,
    /// Mirrored IP DSCP (`innerdscp`, range/enum: `0..63`).
    pub innerdscp: Option<u8>,
    /// Mirrored IP TTL (`innerttl`, range/enum: `0..255`).
    pub innerttl: Option<u8>,
    /// Mirror inner IPv6 packet instead of IPv4 (`innerip6`, range/enum: `bool`).
    pub innerip6: Option<bool>,
}

impl<'a> JmirrorSpec {
    /// Applies a single parsed `jmirror` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("interceptid", FieldVal::U64(v)) => {
                self.interceptid = Some(u32::try_from(*v).map_err(|_| "interceptid out of range")?)
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("innersrcip", FieldVal::Ip(v)) => self.innersrcip = Some(*v),
            ("innerdstip", FieldVal::Ip(v)) => self.innerdstip = Some(*v),
            ("innerproto", FieldVal::U64(v)) => {
                self.innerproto = Some(u8::try_from(*v).map_err(|_| "innerproto out of range")?)
            }
            ("innersport", FieldVal::U64(v)) => {
                self.innersport = Some(u16::try_from(*v).map_err(|_| "innersport out of range")?)
            }
            ("innerdport", FieldVal::U64(v)) => {
                self.innerdport = Some(u16::try_from(*v).map_err(|_| "innerdport out of range")?)
            }
            ("innerdscp", FieldVal::U64(v)) => {
                self.innerdscp = Some(u8::try_from(*v).map_err(|_| "innerdscp out of range")?)
            }
            ("innerttl", FieldVal::U64(v)) => {
                self.innerttl = Some(u8::try_from(*v).map_err(|_| "innerttl out of range")?)
            }
            ("innerip6", FieldVal::Bool(v)) => self.innerip6 = Some(*v),
            ("innerip6", FieldVal::Flag) => self.innerip6 = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

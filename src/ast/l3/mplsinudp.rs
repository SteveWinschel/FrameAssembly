//! MPLS-in-UDP Encapsulation (`mplsinudp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7510. Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// MPLS-in-UDP Encapsulation (`mplsinudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplsinudpSpec {
    /// Top 20-bit MPLS label (`label`, range/enum: `0..1048575`).
    pub label: Option<u32>,
    /// Optional second MPLS label (`label2`, range/enum: `0..1048575`).
    pub label2: Option<u32>,
    /// 3-bit Traffic Class (EXP) (`tcval`, range/enum: `0..7`).
    pub tcval: Option<u8>,
    /// MPLS TTL (`ttlval`, range/enum: `0..255`).
    pub ttlval: Option<u8>,
    /// Bottom-of-Stack (S) bit (`bosval`, range/enum: `bool`).
    pub bosval: Option<bool>,
    /// RFC 7510 ECMP entropy UDP source port (`entropyport`, range/enum: `49152..65535`).
    pub entropyport: Option<u16>,
    /// Inner IPv4 source address (`innersrcip`, range/enum: `IPv4`).
    pub innersrcip: Option<IpAddr>,
    /// Inner IPv4 destination address (`innerdstip`, range/enum: `IPv4`).
    pub innerdstip: Option<IpAddr>,
    /// Inner IP protocol number (`innerproto`, range/enum: `0..255`).
    pub innerproto: Option<u8>,
    /// Inner L4 source port (`innersport`, range/enum: `0..65535`).
    pub innersport: Option<u16>,
    /// Inner L4 destination port (`innerdport`, range/enum: `0..65535`).
    pub innerdport: Option<u16>,
}

impl<'a> MplsinudpSpec {
    /// Applies a single parsed `mplsinudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("label", FieldVal::U64(v)) => {
                self.label = Some(u32::try_from(*v).map_err(|_| "label out of range")?)
            }
            ("label2", FieldVal::U64(v)) => {
                self.label2 = Some(u32::try_from(*v).map_err(|_| "label2 out of range")?)
            }
            ("tcval", FieldVal::U64(v)) => {
                self.tcval = Some(u8::try_from(*v).map_err(|_| "tcval out of range")?)
            }
            ("ttlval", FieldVal::U64(v)) => {
                self.ttlval = Some(u8::try_from(*v).map_err(|_| "ttlval out of range")?)
            }
            ("bosval", FieldVal::Bool(v)) => self.bosval = Some(*v),
            ("bosval", FieldVal::Flag) => self.bosval = Some(true),
            ("entropyport", FieldVal::U64(v)) => {
                self.entropyport = Some(u16::try_from(*v).map_err(|_| "entropyport out of range")?)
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
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

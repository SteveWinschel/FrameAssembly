//! EtherIP (Ethernet-within-IP Encapsulation) (`etherip`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3378. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// EtherIP (Ethernet-within-IP Encapsulation) (`etherip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EtheripSpec {
    /// EtherIP version (must be 3) (`version`, range/enum: `3..3`).
    pub version: Option<u8>,
    /// 12-bit reserved field (`reserved`, range/enum: `0..4095`).
    pub reserved: Option<u16>,
    /// Inner Ethernet destination MAC (`innerdstmac`, range/enum: `MAC`).
    pub innerdstmac: Option<[u8; 6]>,
    /// Inner Ethernet source MAC (`innersrcmac`, range/enum: `MAC`).
    pub innersrcmac: Option<[u8; 6]>,
    /// Inner Ethernet EtherType (`innerethertype`, range/enum: `0..65535`).
    pub innerethertype: Option<u16>,
    /// Optional inner 802.1Q VLAN ID (`cvlan`, range/enum: `0..4095`).
    pub cvlan: Option<u16>,
    /// Optional inner VLAN PCP (`innerpcp`, range/enum: `0..7`).
    pub innerpcp: Option<u8>,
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

impl<'a> EtheripSpec {
    /// Applies a single parsed `etherip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u16::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("innerdstmac", FieldVal::Mac(v)) => self.innerdstmac = Some(*v),
            ("innersrcmac", FieldVal::Mac(v)) => self.innersrcmac = Some(*v),
            ("innerethertype", FieldVal::U64(v)) => {
                self.innerethertype =
                    Some(u16::try_from(*v).map_err(|_| "innerethertype out of range")?)
            }
            ("cvlan", FieldVal::U64(v)) => {
                self.cvlan = Some(u16::try_from(*v).map_err(|_| "cvlan out of range")?)
            }
            ("innerpcp", FieldVal::U64(v)) => {
                self.innerpcp = Some(u8::try_from(*v).map_err(|_| "innerpcp out of range")?)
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

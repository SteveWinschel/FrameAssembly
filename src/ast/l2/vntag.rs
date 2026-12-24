//! Cisco VN-Tag (IEEE 802.1Qbh) (`vntag`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco VN-Tag / IEEE 802.1Qbh draft. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Cisco VN-Tag (IEEE 802.1Qbh) (`vntag`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VntagSpec {
    /// Direction bit (0=to bridge, 1=from bridge) (`dir`, range/enum: `bool`).
    pub dir: Option<bool>,
    /// Pointer bit (`pointer`, range/enum: `bool`).
    pub pointer: Option<bool>,
    /// 14-bit Destination Virtual Interface ID (`dstvif`, range/enum: `0..16383`).
    pub dstvif: Option<u16>,
    /// Looped multicast bit (`looped`, range/enum: `bool`).
    pub looped: Option<bool>,
    /// 2-bit VN-Tag version (`version`, range/enum: `0..3`).
    pub version: Option<u8>,
    /// 12-bit Source Virtual Interface ID (`srcvif`, range/enum: `0..4095`).
    pub srcvif: Option<u16>,
    /// Inner encapsulated EtherType (`innerethertype`, range/enum: `0..65535`).
    pub innerethertype: Option<u16>,
    /// Inner IPv4 source address (`innersrcip`, range/enum: `IPv4`).
    pub innersrcip: Option<IpAddr>,
    /// Inner IPv4 destination address (`innerdstip`, range/enum: `IPv4`).
    pub innerdstip: Option<IpAddr>,
    /// Inner L4 source port (`innersport`, range/enum: `0..65535`).
    pub innersport: Option<u16>,
    /// Inner L4 destination port (`innerdport`, range/enum: `0..65535`).
    pub innerdport: Option<u16>,
}

impl<'a> VntagSpec {
    /// Applies a single parsed `vntag` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dir", FieldVal::Bool(v)) => self.dir = Some(*v),
            ("dir", FieldVal::Flag) => self.dir = Some(true),
            ("pointer", FieldVal::Bool(v)) => self.pointer = Some(*v),
            ("pointer", FieldVal::Flag) => self.pointer = Some(true),
            ("dstvif", FieldVal::U64(v)) => {
                self.dstvif = Some(u16::try_from(*v).map_err(|_| "dstvif out of range")?)
            }
            ("looped", FieldVal::Bool(v)) => self.looped = Some(*v),
            ("looped", FieldVal::Flag) => self.looped = Some(true),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("srcvif", FieldVal::U64(v)) => {
                self.srcvif = Some(u16::try_from(*v).map_err(|_| "srcvif out of range")?)
            }
            ("innerethertype", FieldVal::U64(v)) => {
                self.innerethertype =
                    Some(u16::try_from(*v).map_err(|_| "innerethertype out of range")?)
            }
            ("innersrcip", FieldVal::Ip(v)) => self.innersrcip = Some(*v),
            ("innerdstip", FieldVal::Ip(v)) => self.innerdstip = Some(*v),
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

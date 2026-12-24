//! IEEE 802.1BR Bridge Port Extension (E-TAG) (`etag`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1BR-2012 / IEEE 802.1Q. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// IEEE 802.1BR Bridge Port Extension (E-TAG) (`etag`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EtagSpec {
    /// E-TAG Priority Code Point (`epcp`, range/enum: `0..7`).
    pub epcp: Option<u8>,
    /// E-TAG Drop Eligible Indicator (`edei`, range/enum: `bool`).
    pub edei: Option<bool>,
    /// 12-bit Ingress E-CID Base (`ingressecidbase`, range/enum: `0..4095`).
    pub ingressecidbase: Option<u16>,
    /// E-TAG reserved bits (`reserved`, range/enum: `0..3`).
    pub reserved: Option<u8>,
    /// 2-bit Group indicator (`grp`, range/enum: `0..3`).
    pub grp: Option<u8>,
    /// 12-bit E-CID Base (`ecidbase`, range/enum: `0..4095`).
    pub ecidbase: Option<u16>,
    /// 8-bit Ingress E-CID Extension (`ingressecidext`, range/enum: `0..255`).
    pub ingressecidext: Option<u8>,
    /// 8-bit E-CID Extension (`ecidext`, range/enum: `0..255`).
    pub ecidext: Option<u8>,
    /// Inner encapsulated EtherType (`innerethertype`, range/enum: `0..65535`).
    pub innerethertype: Option<u16>,
    /// Inner IPv4 source address (`innersrcip`, range/enum: `IPv4`).
    pub innersrcip: Option<IpAddr>,
    /// Inner IPv4 destination address (`innerdstip`, range/enum: `IPv4`).
    pub innerdstip: Option<IpAddr>,
    /// Inner UDP source port (`innersport`, range/enum: `0..65535`).
    pub innersport: Option<u16>,
    /// Inner UDP destination port (`innerdport`, range/enum: `0..65535`).
    pub innerdport: Option<u16>,
}

impl<'a> EtagSpec {
    /// Applies a single parsed `etag` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("epcp", FieldVal::U64(v)) => {
                self.epcp = Some(u8::try_from(*v).map_err(|_| "epcp out of range")?)
            }
            ("edei", FieldVal::Bool(v)) => self.edei = Some(*v),
            ("edei", FieldVal::Flag) => self.edei = Some(true),
            ("ingressecidbase", FieldVal::U64(v)) => {
                self.ingressecidbase =
                    Some(u16::try_from(*v).map_err(|_| "ingressecidbase out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("grp", FieldVal::U64(v)) => {
                self.grp = Some(u8::try_from(*v).map_err(|_| "grp out of range")?)
            }
            ("ecidbase", FieldVal::U64(v)) => {
                self.ecidbase = Some(u16::try_from(*v).map_err(|_| "ecidbase out of range")?)
            }
            ("ingressecidext", FieldVal::U64(v)) => {
                self.ingressecidext =
                    Some(u8::try_from(*v).map_err(|_| "ingressecidext out of range")?)
            }
            ("ecidext", FieldVal::U64(v)) => {
                self.ecidext = Some(u8::try_from(*v).map_err(|_| "ecidext out of range")?)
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

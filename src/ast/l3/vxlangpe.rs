//! VXLAN Generic Protocol Extension (VXLAN-GPE) (`vxlangpe`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-ietf-nvo3-vxlan-gpe-13 (IANA UDP 4790). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;

/// VXLAN Generic Protocol Extension (VXLAN-GPE) (`vxlangpe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VxlangpeSpec {
    /// VXLAN-GPE version (0) (`ver`, range/enum: `0..3`).
    pub ver: Option<u8>,
    /// I (VNI present) flag (`ibit`, range/enum: `bool`).
    pub ibit: Option<bool>,
    /// P (Next Protocol present) flag (`pbit`, range/enum: `bool`).
    pub pbit: Option<bool>,
    /// B (BUM traffic) flag (`bbit`, range/enum: `bool`).
    pub bbit: Option<bool>,
    /// O (OAM packet) flag (`obit`, range/enum: `bool`).
    pub obit: Option<bool>,
    /// Next protocol (1=IPv4, 2=IPv6, 3=Ethernet, 4=NSH) (`nxtproto`, range/enum: `1..4`).
    pub nxtproto: Option<u8>,
    /// 24-bit VXLAN Network Identifier (`vni`, range/enum: `0..16777215`).
    pub vni: Option<u32>,
}

impl<'a> VxlangpeSpec {
    /// Applies a single parsed `vxlangpe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("ibit", FieldVal::Bool(v)) => self.ibit = Some(*v),
            ("ibit", FieldVal::Flag) => self.ibit = Some(true),
            ("pbit", FieldVal::Bool(v)) => self.pbit = Some(*v),
            ("pbit", FieldVal::Flag) => self.pbit = Some(true),
            ("bbit", FieldVal::Bool(v)) => self.bbit = Some(*v),
            ("bbit", FieldVal::Flag) => self.bbit = Some(true),
            ("obit", FieldVal::Bool(v)) => self.obit = Some(*v),
            ("obit", FieldVal::Flag) => self.obit = Some(true),
            ("nxtproto", FieldVal::U64(v)) => {
                self.nxtproto = Some(u8::try_from(*v).map_err(|_| "nxtproto out of range")?);
            }
            ("vni", FieldVal::U64(v)) => {
                self.vni = Some(u32::try_from(*v).map_err(|_| "vni out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

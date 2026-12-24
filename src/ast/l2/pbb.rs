//! IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG) (`pbb`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1ah-2008 / IEEE 802.1Q. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG) (`pbb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PbbSpec {
    /// I-TAG Priority Code Point (`ipcp`, range/enum: `0..7`).
    pub ipcp: Option<u8>,
    /// I-TAG Drop Eligible Indicator (`idei`, range/enum: `bool`).
    pub idei: Option<bool>,
    /// Use Customer Addresses bit (`uca`, range/enum: `bool`).
    pub uca: Option<bool>,
    /// I-TAG reserved bit 1 (`res1`, range/enum: `bool`).
    pub res1: Option<bool>,
    /// I-TAG reserved bits 2 (`res2`, range/enum: `0..3`).
    pub res2: Option<u8>,
    /// 24-bit Backbone Service Instance Identifier (`isid`, range/enum: `0..16777215`).
    pub isid: Option<u32>,
    /// Optional outer B-VLAN ID (0x88A8) wrapper (`bvid`, range/enum: `0..4095`).
    pub bvid: Option<u16>,
    /// Backbone source MAC address (`bsrcmac`, range/enum: `MAC`).
    pub bsrcmac: Option<[u8; 6]>,
    /// Backbone destination MAC address (`bdstmac`, range/enum: `MAC`).
    pub bdstmac: Option<[u8; 6]>,
    /// Inner customer source MAC (`innersrcmac`, range/enum: `MAC`).
    pub innersrcmac: Option<[u8; 6]>,
    /// Inner customer destination MAC (`innerdstmac`, range/enum: `MAC`).
    pub innerdstmac: Option<[u8; 6]>,
    /// Inner customer EtherType (`innerethertype`, range/enum: `0..65535`).
    pub innerethertype: Option<u16>,
    /// Optional inner customer C-VLAN ID (`cvlan`, range/enum: `0..4095`).
    pub cvlan: Option<u16>,
}

impl<'a> PbbSpec {
    /// Applies a single parsed `pbb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ipcp", FieldVal::U64(v)) => {
                self.ipcp = Some(u8::try_from(*v).map_err(|_| "ipcp out of range")?)
            }
            ("idei", FieldVal::Bool(v)) => self.idei = Some(*v),
            ("idei", FieldVal::Flag) => self.idei = Some(true),
            ("uca", FieldVal::Bool(v)) => self.uca = Some(*v),
            ("uca", FieldVal::Flag) => self.uca = Some(true),
            ("res1", FieldVal::Bool(v)) => self.res1 = Some(*v),
            ("res1", FieldVal::Flag) => self.res1 = Some(true),
            ("res2", FieldVal::U64(v)) => {
                self.res2 = Some(u8::try_from(*v).map_err(|_| "res2 out of range")?)
            }
            ("isid", FieldVal::U64(v)) => {
                self.isid = Some(u32::try_from(*v).map_err(|_| "isid out of range")?)
            }
            ("bvid", FieldVal::U64(v)) => {
                self.bvid = Some(u16::try_from(*v).map_err(|_| "bvid out of range")?)
            }
            ("bsrcmac", FieldVal::Mac(v)) => self.bsrcmac = Some(*v),
            ("bdstmac", FieldVal::Mac(v)) => self.bdstmac = Some(*v),
            ("innersrcmac", FieldVal::Mac(v)) => self.innersrcmac = Some(*v),
            ("innerdstmac", FieldVal::Mac(v)) => self.innerdstmac = Some(*v),
            ("innerethertype", FieldVal::U64(v)) => {
                self.innerethertype =
                    Some(u16::try_from(*v).map_err(|_| "innerethertype out of range")?)
            }
            ("cvlan", FieldVal::U64(v)) => {
                self.cvlan = Some(u16::try_from(*v).map_err(|_| "cvlan out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

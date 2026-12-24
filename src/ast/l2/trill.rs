//! IETF TRILL (Transparent Interconnection of Lots of Links) (`trill`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6325. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IETF TRILL (Transparent Interconnection of Lots of Links) (`trill`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrillSpec {
    /// TRILL protocol version (`version`, range/enum: `0..3`).
    pub version: Option<u8>,
    /// TRILL reserved bits (`reserved`, range/enum: `0..3`).
    pub reserved: Option<u8>,
    /// Multi-destination (M) bit (`multidest`, range/enum: `bool`).
    pub multidest: Option<bool>,
    /// Options length in 32-bit words (`optlen`, range/enum: `0..31`).
    pub optlen: Option<u8>,
    /// 6-bit RBridge hop count (`hopcount`, range/enum: `0..63`).
    pub hopcount: Option<u8>,
    /// Egress RBridge nickname (`egressnick`, range/enum: `0..65535`).
    pub egressnick: Option<u16>,
    /// Ingress RBridge nickname (`ingressnick`, range/enum: `0..65535`).
    pub ingressnick: Option<u16>,
    /// Critical hop-by-hop option flag (`chb`, range/enum: `bool`).
    pub chb: Option<bool>,
    /// Critical ingress-to-egress option flag (`ce2e`, range/enum: `bool`).
    pub ce2e: Option<bool>,
    /// Inner Ethernet source MAC (`innersrcmac`, range/enum: `MAC`).
    pub innersrcmac: Option<[u8; 6]>,
    /// Inner Ethernet destination MAC (`innerdstmac`, range/enum: `MAC`).
    pub innerdstmac: Option<[u8; 6]>,
    /// Optional inner C-VLAN tag (`cvlan`, range/enum: `0..4095`).
    pub cvlan: Option<u16>,
    /// Inner Ethernet EtherType (`innerethertype`, range/enum: `0..65535`).
    pub innerethertype: Option<u16>,
}

impl<'a> TrillSpec {
    /// Applies a single parsed `trill` modifier onto this specification.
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
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("multidest", FieldVal::Bool(v)) => self.multidest = Some(*v),
            ("multidest", FieldVal::Flag) => self.multidest = Some(true),
            ("optlen", FieldVal::U64(v)) => {
                self.optlen = Some(u8::try_from(*v).map_err(|_| "optlen out of range")?)
            }
            ("hopcount", FieldVal::U64(v)) => {
                self.hopcount = Some(u8::try_from(*v).map_err(|_| "hopcount out of range")?)
            }
            ("egressnick", FieldVal::U64(v)) => {
                self.egressnick = Some(u16::try_from(*v).map_err(|_| "egressnick out of range")?)
            }
            ("ingressnick", FieldVal::U64(v)) => {
                self.ingressnick = Some(u16::try_from(*v).map_err(|_| "ingressnick out of range")?)
            }
            ("chb", FieldVal::Bool(v)) => self.chb = Some(*v),
            ("chb", FieldVal::Flag) => self.chb = Some(true),
            ("ce2e", FieldVal::Bool(v)) => self.ce2e = Some(*v),
            ("ce2e", FieldVal::Flag) => self.ce2e = Some(true),
            ("innersrcmac", FieldVal::Mac(v)) => self.innersrcmac = Some(*v),
            ("innerdstmac", FieldVal::Mac(v)) => self.innerdstmac = Some(*v),
            ("cvlan", FieldVal::U64(v)) => {
                self.cvlan = Some(u16::try_from(*v).map_err(|_| "cvlan out of range")?)
            }
            ("innerethertype", FieldVal::U64(v)) => {
                self.innerethertype =
                    Some(u16::try_from(*v).map_err(|_| "innerethertype out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

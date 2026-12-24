//! Banyan VINES Fragmentation Protocol (FRP) (`vinesfrp`) Abstract Syntax Tree definitions.
//!
//! Standard: Banyan VINES FRP (IANA IP Proto 83). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Banyan VINES Fragmentation Protocol (FRP) (`vinesfrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VinesfrpSpec {
    /// FRP fragment sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Fragment flags (0x01=BOM, 0x02=EOM) (`flags`, range/enum: `0..3`).
    pub flags: Option<u8>,
    /// Beginning of Message flag (`bom`, range/enum: `bool`).
    pub bom: Option<bool>,
    /// End of Message flag (`eom`, range/enum: `bool`).
    pub eom: Option<bool>,
    /// Reserved padding byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// Inner VINES IP checksum (`vipcksum`, range/enum: `0..65535`).
    pub vipcksum: Option<u16>,
    /// Inner VINES IP protocol (`vipproto`, range/enum: `0..255`).
    pub vipproto: Option<u8>,
    /// Inner destination network (`dstnet`, range/enum: `0..4294967295`).
    pub dstnet: Option<u32>,
    /// Inner destination subnet (`dstsub`, range/enum: `0..65535`).
    pub dstsub: Option<u16>,
    /// Inner source network (`srcnet`, range/enum: `0..4294967295`).
    pub srcnet: Option<u32>,
    /// Inner source subnet (`srcsub`, range/enum: `0..65535`).
    pub srcsub: Option<u16>,
}

impl<'a> VinesfrpSpec {
    /// Applies a single parsed `vinesfrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("bom", FieldVal::Bool(v)) => self.bom = Some(*v),
            ("bom", FieldVal::Flag) => self.bom = Some(true),
            ("eom", FieldVal::Bool(v)) => self.eom = Some(*v),
            ("eom", FieldVal::Flag) => self.eom = Some(true),
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("vipcksum", FieldVal::U64(v)) => {
                self.vipcksum = Some(u16::try_from(*v).map_err(|_| "vipcksum out of range")?)
            }
            ("vipproto", FieldVal::U64(v)) => {
                self.vipproto = Some(u8::try_from(*v).map_err(|_| "vipproto out of range")?)
            }
            ("dstnet", FieldVal::U64(v)) => {
                self.dstnet = Some(u32::try_from(*v).map_err(|_| "dstnet out of range")?)
            }
            ("dstsub", FieldVal::U64(v)) => {
                self.dstsub = Some(u16::try_from(*v).map_err(|_| "dstsub out of range")?)
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u32::try_from(*v).map_err(|_| "srcnet out of range")?)
            }
            ("srcsub", FieldVal::U64(v)) => {
                self.srcsub = Some(u16::try_from(*v).map_err(|_| "srcsub out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

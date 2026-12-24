//! Fibre Channel over IP (IANA 133) (`fcipproto`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6172 / IANA 133 (pre-standard raw IP FC encapsulation). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Fibre Channel over IP (IANA 133) (`fcipproto`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FcipprotoSpec {
    /// FC R_CTL routing control (`rctl`, range/enum: `0..255`).
    pub rctl: Option<u8>,
    /// 24-bit Destination FC_ID (`did`, range/enum: `0..16777215`).
    pub did: Option<u32>,
    /// CS_CTL / Priority (`csctl`, range/enum: `0..255`).
    pub csctl: Option<u8>,
    /// 24-bit Source FC_ID (`sid`, range/enum: `0..16777215`).
    pub sid: Option<u32>,
    /// FC Type (0x08=FCP, 0x01=ELS) (`fctype`, range/enum: `0..255`).
    pub fctype: Option<u8>,
    /// 24-bit Frame Control (`fctl`, range/enum: `0..16777215`).
    pub fctl: Option<u32>,
    /// Sequence ID (`seqid`, range/enum: `0..255`).
    pub seqid: Option<u8>,
    /// Sequence count (`seqcnt`, range/enum: `0..65535`).
    pub seqcnt: Option<u16>,
    /// Originator Exchange ID (`oxid`, range/enum: `0..65535`).
    pub oxid: Option<u16>,
    /// Responder Exchange ID (`rxid`, range/enum: `0..65535`).
    pub rxid: Option<u16>,
}

impl<'a> FcipprotoSpec {
    /// Applies a single parsed `fcipproto` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rctl", FieldVal::U64(v)) => {
                self.rctl = Some(u8::try_from(*v).map_err(|_| "rctl out of range")?);
            }
            ("did", FieldVal::U64(v)) => {
                self.did = Some(u32::try_from(*v).map_err(|_| "did out of range")?);
            }
            ("csctl", FieldVal::U64(v)) => {
                self.csctl = Some(u8::try_from(*v).map_err(|_| "csctl out of range")?);
            }
            ("sid", FieldVal::U64(v)) => {
                self.sid = Some(u32::try_from(*v).map_err(|_| "sid out of range")?);
            }
            ("fctype", FieldVal::U64(v)) => {
                self.fctype = Some(u8::try_from(*v).map_err(|_| "fctype out of range")?);
            }
            ("fctl", FieldVal::U64(v)) => {
                self.fctl = Some(u32::try_from(*v).map_err(|_| "fctl out of range")?);
            }
            ("seqid", FieldVal::U64(v)) => {
                self.seqid = Some(u8::try_from(*v).map_err(|_| "seqid out of range")?);
            }
            ("seqcnt", FieldVal::U64(v)) => {
                self.seqcnt = Some(u16::try_from(*v).map_err(|_| "seqcnt out of range")?);
            }
            ("oxid", FieldVal::U64(v)) => {
                self.oxid = Some(u16::try_from(*v).map_err(|_| "oxid out of range")?);
            }
            ("rxid", FieldVal::U64(v)) => {
                self.rxid = Some(u16::try_from(*v).map_err(|_| "rxid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! MPLS CESoPSN Pseudowire over UDP (RFC 5086) (`pwcesopsn`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5086 (CESoPSN, Structure-Aware TDM Circuit Emulation). Layer: `L2` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MPLS CESoPSN Pseudowire over UDP (RFC 5086) (`pwcesopsn`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PwcesopsnSpec {
    /// Control word nibble (0000) (`bits03`, range/enum: `0..15`).
    pub bits03: Option<u8>,
    /// Local/remote TDM defect flags (L/R/M) (`lm`, range/enum: `0..3`).
    pub lm: Option<u8>,
    /// R bit (`rbit`, range/enum: `true|false`).
    pub rbit: Option<bool>,
    /// Fragmentation indicator (`frag`, range/enum: `0..3`).
    pub frag: Option<u8>,
    /// CW length field (`length`, range/enum: `0..63`).
    pub length: Option<u8>,
    /// PW sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// NxDS0 TDM timeslot payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PwcesopsnSpec {
    /// Applies a single parsed `pwcesopsn` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("bits03", FieldVal::U64(v)) => {
                self.bits03 = Some(u8::try_from(*v).map_err(|_| "bits03 out of range")?);
            }
            ("lm", FieldVal::U64(v)) => {
                self.lm = Some(u8::try_from(*v).map_err(|_| "lm out of range")?);
            }
            ("rbit", FieldVal::Bool(v)) => self.rbit = Some(*v),
            ("rbit", FieldVal::Flag) => self.rbit = Some(true),
            ("frag", FieldVal::U64(v)) => {
                self.frag = Some(u8::try_from(*v).map_err(|_| "frag out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u8::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

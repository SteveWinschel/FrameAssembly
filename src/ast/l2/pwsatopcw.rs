//! MPLS SAToP Pseudowire over UDP (RFC 4553) (`pwsatopcw`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4553 (SAToP, Structure-Agnostic TDM over Packet). Layer: `L2` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MPLS SAToP Pseudowire over UDP (RFC 4553) (`pwsatopcw`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PwsatopcwSpec {
    /// Control word nibble (0000) (`bits03`, range/enum: `0..15`).
    pub bits03: Option<u8>,
    /// L/R/M flags (`flags`, range/enum: `0..15`).
    pub flags: Option<u8>,
    /// CW length field (`length`, range/enum: `0..63`).
    pub length: Option<u8>,
    /// PW sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Unstructured E1/T1 bitstream (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PwsatopcwSpec {
    /// Applies a single parsed `pwsatopcw` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("bits03", FieldVal::U64(v)) => {
                self.bits03 = Some(u8::try_from(*v).map_err(|_| "bits03 out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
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

//! MPLS Inferred Loss Measurement (RFC 6374 ILM) (`mplspmilm`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6374 (GAL Label 13 + G-ACh 0x000B). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS Inferred Loss Measurement (RFC 6374 ILM) (`mplspmilm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplspmilmSpec {
    /// PM version (0) (`ver`, range/enum: `0..15`).
    pub ver: Option<u8>,
    /// Query/Response flags (`pmflags`, range/enum: `0..15`).
    pub pmflags: Option<u8>,
    /// Control code (`ctrlcode`, range/enum: `0..255`).
    pub ctrlcode: Option<u8>,
    /// Data flags (`dflags`, range/enum: `0..15`).
    pub dflags: Option<u8>,
    /// Origin timestamp format (`otf`, range/enum: `0..15`).
    pub otf: Option<u8>,
    /// PM session identifier (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Counter 1 (`counter1`, range/enum: `0..18446744073709551615`).
    pub counter1: Option<u64>,
    /// Counter 2 (`counter2`, range/enum: `0..18446744073709551615`).
    pub counter2: Option<u64>,
}

impl<'a> MplspmilmSpec {
    /// Applies a single parsed `mplspmilm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("pmflags", FieldVal::U64(v)) => {
                self.pmflags = Some(u8::try_from(*v).map_err(|_| "pmflags out of range")?);
            }
            ("ctrlcode", FieldVal::U64(v)) => {
                self.ctrlcode = Some(u8::try_from(*v).map_err(|_| "ctrlcode out of range")?);
            }
            ("dflags", FieldVal::U64(v)) => {
                self.dflags = Some(u8::try_from(*v).map_err(|_| "dflags out of range")?);
            }
            ("otf", FieldVal::U64(v)) => {
                self.otf = Some(u8::try_from(*v).map_err(|_| "otf out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("counter1", FieldVal::U64(v)) => self.counter1 = Some(*v),
            ("counter2", FieldVal::U64(v)) => self.counter2 = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

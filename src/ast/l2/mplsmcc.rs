//! MPLS-TP Management Communication Channel (G-ACh 0x0001) (`mplsmcc`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5586 / RFC 5718 (GAL Label 13 + G-ACh Channel Type 0x0001). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MPLS-TP Management Communication Channel (G-ACh 0x0001) (`mplsmcc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplsmccSpec {
    /// G-ACh version (0) (`achver`, range/enum: `0..15`).
    pub achver: Option<u8>,
    /// MCC management payload (`mccdata`, range/enum: `bytes`).
    pub mccdata: Option<Vec<u8>>,
}

impl<'a> MplsmccSpec {
    /// Applies a single parsed `mplsmcc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("achver", FieldVal::U64(v)) => {
                self.achver = Some(u8::try_from(*v).map_err(|_| "achver out of range")?);
            }
            ("mccdata", FieldVal::Bytes(v)) => self.mccdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

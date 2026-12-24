//! IEEE 1722 Clock Reference Format (`crf`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 1722-2016 Clause 10 (AVTP subtype 0x04). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 1722 Clock Reference Format (`crf`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrfSpec {
    /// CRF type (`type`, range/enum: `0..255`).
    pub r#type: Option<u8>,
    /// CRF data length (`crflen`, range/enum: `0..65535`).
    pub crflen: Option<u16>,
}

impl<'a> CrfSpec {
    /// Applies a single parsed `crf` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("type", FieldVal::U64(v)) => {
                self.r#type = Some(u8::try_from(*v).map_err(|_| "type out of range")?);
            }
            ("crflen", FieldVal::U64(v)) => {
                self.crflen = Some(u16::try_from(*v).map_err(|_| "crflen out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Twisted Banana Binary Serialization (`banana`) Abstract Syntax Tree definitions.
//!
//! Standard: Twisted Spread / Banana Binary Wire Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Twisted Banana Binary Serialization (`banana`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BananaSpec {
    /// Banana type tag (0x80=LIST, 0x81=INT, 0x82=STRING) (`btype`, range/enum: `0x80..0x87`).
    pub btype: Option<u8>,
    /// Base-128 encoded argument/value bytes (`bval`, range/enum: `0..1400B`).
    pub bval: Option<Vec<u8>>,
}

impl<'a> BananaSpec {
    /// Applies a single parsed `banana` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("btype", FieldVal::U64(v)) => {
                self.btype = Some(u8::try_from(*v).map_err(|_| "btype out of range")?);
            }
            ("bval", FieldVal::Bytes(v)) => self.bval = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

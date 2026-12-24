//! Apache Etch Binary RPC Protocol (`etch`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache Etch Wire Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Apache Etch Binary RPC Protocol (`etch`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EtchSpec {
    /// Etch magic signature (0xDEADBEEF) (`signature`, range/enum: `0xDEADBEEF`).
    pub signature: Option<u32>,
    /// Message body byte length (`msglength`, range/enum: `2..65535`).
    pub msglength: Option<u32>,
    /// Etch binary encoding version (`version`, range/enum: `3..3`).
    pub version: Option<u8>,
    /// Message type hash/ID (`typecode`, range/enum: `0..4294967295`).
    pub typecode: Option<u32>,
    /// Encoded Etch key-value struct ending in 0x81 (`body`, range/enum: `1..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> EtchSpec {
    /// Applies a single parsed `etch` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("signature", FieldVal::U64(v)) => {
                self.signature = Some(u32::try_from(*v).map_err(|_| "signature out of range")?);
            }
            ("msglength", FieldVal::U64(v)) => {
                self.msglength = Some(u32::try_from(*v).map_err(|_| "msglength out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("typecode", FieldVal::U64(v)) => {
                self.typecode = Some(u32::try_from(*v).map_err(|_| "typecode out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Distributed Ruby (DRb) Protocol (`drb`) Abstract Syntax Tree definitions.
//!
//! Standard: Ruby Standard Library DRb Wire Protocol (TCP 8787). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Distributed Ruby (DRb) Protocol (`drb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DrbSpec {
    /// Marshal-encoded receiver reference (`reftag`, range/enum: `3..64B`).
    pub reftag: Option<Vec<u8>>,
    /// Marshal-encoded method name (`msgid`, range/enum: `3..64B`).
    pub msgid: Option<Vec<u8>>,
    /// Marshal-encoded argument count (`arglen`, range/enum: `3..64B`).
    pub arglen: Option<Vec<u8>>,
    /// Marshal-encoded block value (`block`, range/enum: `3..64B`).
    pub block: Option<Vec<u8>>,
}

impl<'a> DrbSpec {
    /// Applies a single parsed `drb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("reftag", FieldVal::Bytes(v)) => self.reftag = Some(v.clone()),
            ("msgid", FieldVal::Bytes(v)) => self.msgid = Some(v.clone()),
            ("arglen", FieldVal::Bytes(v)) => self.arglen = Some(v.clone()),
            ("block", FieldVal::Bytes(v)) => self.block = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

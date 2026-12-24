//! Transport Adapter Layer Interface (RFC 3094) (`tali`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3094 (Tekelec's Transport Adapter Layer Interface). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Transport Adapter Layer Interface (RFC 3094) (`tali`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TaliSpec<'a> {
    /// TALI sync preamble (`sync`, range/enum: `4 ASCII bytes`).
    pub sync: Option<&'a str>,
    /// TALI opcode (test/allo/proh/sccr/...) (`opcode`, range/enum: `4 ASCII bytes`).
    pub opcode: Option<&'a str>,
    /// Little-endian MSU length (`msulen`, range/enum: `0..272`).
    pub msulen: Option<u16>,
    /// Optional SS7 MSU payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> TaliSpec<'a> {
    /// Applies a single parsed `tali` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sync", FieldVal::Str(v)) => self.sync = Some(*v),
            ("opcode", FieldVal::Str(v)) => self.opcode = Some(*v),
            ("msulen", FieldVal::U64(v)) => {
                self.msulen = Some(u16::try_from(*v).map_err(|_| "msulen out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Open Sound Control (OSC 1.0/1.1) (`osc`) Abstract Syntax Tree definitions.
//!
//! Standard: Open Sound Control 1.0/1.1 Specification (opensoundcontrol.stanford.edu). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Open Sound Control (OSC 1.0/1.1) (`osc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OscSpec<'a> {
    /// OSC SLIP/length-prefixed frame size (`length`, range/enum: `4..65535`).
    pub length: Option<u32>,
    /// OSC address pattern (`path`, range/enum: `4-byte padded ASCII`).
    pub path: Option<&'a str>,
    /// OSC type tag string (`typetag`, range/enum: `4-byte padded ASCII`).
    pub typetag: Option<&'a str>,
    /// Encoded OSC arguments (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> OscSpec<'a> {
    /// Applies a single parsed `osc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("typetag", FieldVal::Str(v)) => self.typetag = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

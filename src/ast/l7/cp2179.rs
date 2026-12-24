//! CP2179 SCADA Protocol (`cp2179`) Abstract Syntax Tree definitions.
//!
//! Standard: CP2179 SCADA RTU-Master Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// CP2179 SCADA Protocol (`cp2179`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cp2179Spec {
    /// RTU address (`rtuaddr`, range/enum: `0..255`).
    pub rtuaddr: Option<u8>,
    /// CP2179 function code (`func`, range/enum: `0..255`).
    pub func: Option<u8>,
    /// Master station address (`masteraddr`, range/enum: `0..255`).
    pub masteraddr: Option<u8>,
    /// Request vs response frame (`reqframe`, range/enum: `bool`).
    pub reqframe: Option<bool>,
    /// Register/status payload (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> Cp2179Spec {
    /// Applies a single parsed `cp2179` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rtuaddr", FieldVal::U64(v)) => {
                self.rtuaddr = Some(u8::try_from(*v).map_err(|_| "rtuaddr out of range")?);
            }
            ("func", FieldVal::U64(v)) => {
                self.func = Some(u8::try_from(*v).map_err(|_| "func out of range")?);
            }
            ("masteraddr", FieldVal::U64(v)) => {
                self.masteraddr = Some(u8::try_from(*v).map_err(|_| "masteraddr out of range")?);
            }
            ("reqframe", FieldVal::Bool(v)) => self.reqframe = Some(*v),
            ("reqframe", FieldVal::Flag) => self.reqframe = Some(true),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

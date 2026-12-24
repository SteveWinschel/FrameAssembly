//! Aastra/Mitel DECT-over-Ethernet (0xA000) (`dectmitel`) Abstract Syntax Tree definitions.
//!
//! Standard: Mitel DECT-over-Ethernet (EtherType 0xA000). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Aastra/Mitel DECT-over-Ethernet (0xA000) (`dectmitel`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DectmitelSpec {
    /// DECT-over-Ethernet payload (`dectdata`, range/enum: `bytes`).
    pub dectdata: Option<Vec<u8>>,
}

impl<'a> DectmitelSpec {
    /// Applies a single parsed `dectmitel` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dectdata", FieldVal::Bytes(v)) => self.dectdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Banyan VINES Echo (0x0BAF) (`vinesecho`) Abstract Syntax Tree definitions.
//!
//! Standard: Banyan VINES Echo (EtherType 0x0BAF). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Banyan VINES Echo (0x0BAF) (`vinesecho`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VinesechoSpec {
    /// Echo payload bytes (`echodata`, range/enum: `bytes`).
    pub echodata: Option<Vec<u8>>,
}

impl<'a> VinesechoSpec {
    /// Applies a single parsed `vinesecho` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("echodata", FieldVal::Bytes(v)) => self.echodata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

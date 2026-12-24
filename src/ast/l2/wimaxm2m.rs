//! WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0) (`wimaxm2m`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.16 WiMAX M2M (EtherType 0x08F0). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0) (`wimaxm2m`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Wimaxm2mSpec {
    /// WiMAX MAC-to-MAC payload (`m2mdata`, range/enum: `bytes`).
    pub m2mdata: Option<Vec<u8>>,
}

impl<'a> Wimaxm2mSpec {
    /// Applies a single parsed `wimaxm2m` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("m2mdata", FieldVal::Bytes(v)) => self.m2mdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

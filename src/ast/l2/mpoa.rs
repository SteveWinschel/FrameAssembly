//! ATM MPOA over Ethernet (0x884C) (`mpoa`) Abstract Syntax Tree definitions.
//!
//! Standard: ATM Forum AF-MPOA-0087 (EtherType 0x884C). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ATM MPOA over Ethernet (0x884C) (`mpoa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MpoaSpec {
    /// MPOA cache tag (`tag`, range/enum: `0..65535`).
    pub tag: Option<u16>,
    /// MPOA encapsulated payload (`mpoadata`, range/enum: `bytes`).
    pub mpoadata: Option<Vec<u8>>,
}

impl<'a> MpoaSpec {
    /// Applies a single parsed `mpoa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u16::try_from(*v).map_err(|_| "tag out of range")?);
            }
            ("mpoadata", FieldVal::Bytes(v)) => self.mpoadata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

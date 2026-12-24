//! Banyan VINES over IEEE 802.2 LLC (SAP 0xBC) (`vinesllc`) Abstract Syntax Tree definitions.
//!
//! Standard: Banyan VINES LLC (DSAP/SSAP 0xBC). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Banyan VINES over IEEE 802.2 LLC (SAP 0xBC) (`vinesllc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VinesllcSpec {
    /// VINES LLC protocol byte (`vproto`, range/enum: `0..255`).
    pub vproto: Option<u8>,
    /// VINES LLC payload bytes (`vdata`, range/enum: `bytes`).
    pub vdata: Option<Vec<u8>>,
}

impl<'a> VinesllcSpec {
    /// Applies a single parsed `vinesllc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("vproto", FieldVal::U64(v)) => {
                self.vproto = Some(u8::try_from(*v).map_err(|_| "vproto out of range")?);
            }
            ("vdata", FieldVal::Bytes(v)) => self.vdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! HP Extended LLC (SAP 0xF8) (`hpextllc`) Abstract Syntax Tree definitions.
//!
//! Standard: HP Extended LLC (DSAP/SSAP 0xF8). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// HP Extended LLC (SAP 0xF8) (`hpextllc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HpextllcSpec {
    /// HP extended DSAP (`dxsap`, range/enum: `0..65535`).
    pub dxsap: Option<u16>,
    /// HP extended SSAP (`sxsap`, range/enum: `0..65535`).
    pub sxsap: Option<u16>,
    /// HPEXT payload (`hpdata`, range/enum: `bytes`).
    pub hpdata: Option<Vec<u8>>,
}

impl<'a> HpextllcSpec {
    /// Applies a single parsed `hpextllc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dxsap", FieldVal::U64(v)) => {
                self.dxsap = Some(u16::try_from(*v).map_err(|_| "dxsap out of range")?);
            }
            ("sxsap", FieldVal::U64(v)) => {
                self.sxsap = Some(u16::try_from(*v).map_err(|_| "sxsap out of range")?);
            }
            ("hpdata", FieldVal::Bytes(v)) => self.hpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

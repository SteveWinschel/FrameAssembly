//! AUTOSAR UDP Network Management (`autosarnm`) Abstract Syntax Tree definitions.
//!
//! Standard: AUTOSAR Specification of UDP Network Management. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AUTOSAR UDP Network Management (`autosarnm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutosarnmSpec {
    /// Source Node Identifier (SNI) (`nodeid`, range/enum: `0..255`).
    pub nodeid: Option<u8>,
    /// Control Bit Vector (RMR/NMCoord/PNI/AWB) (`cbv`, range/enum: `0..255`).
    pub cbv: Option<u8>,
    /// 6+ byte NM user data / PN bits (`userdata`, range/enum: `0..1400B`).
    pub userdata: Option<Vec<u8>>,
}

impl<'a> AutosarnmSpec {
    /// Applies a single parsed `autosarnm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nodeid", FieldVal::U64(v)) => {
                self.nodeid = Some(u8::try_from(*v).map_err(|_| "nodeid out of range")?);
            }
            ("cbv", FieldVal::U64(v)) => {
                self.cbv = Some(u8::try_from(*v).map_err(|_| "cbv out of range")?);
            }
            ("userdata", FieldVal::Bytes(v)) => self.userdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

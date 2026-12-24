//! MPLS-TP Lock Instruct (RFC 6435 LI) (`mplstplock`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6435 (GAL Label 13 + G-ACh 0x0026). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS-TP Lock Instruct (RFC 6435 LI) (`mplstplock`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplstplockSpec {
    /// LI version (1) (`ver`, range/enum: `0..15`).
    pub ver: Option<u8>,
    /// Reserved byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// Refresh timer in seconds (`refreshtimer`, range/enum: `0..65535`).
    pub refreshtimer: Option<u16>,
}

impl<'a> MplstplockSpec {
    /// Applies a single parsed `mplstplock` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("refreshtimer", FieldVal::U64(v)) => {
                self.refreshtimer =
                    Some(u16::try_from(*v).map_err(|_| "refreshtimer out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

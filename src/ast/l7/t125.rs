//! ITU-T T.125 Multipoint Communication Service (MCS) (`t125`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T T.125 / MS-RDPBCGR. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ITU-T T.125 Multipoint Communication Service (MCS) (`t125`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct T125Spec {
    /// Calling domain selector (`callingdom`, range/enum: `0..255`).
    pub callingdom: Option<u8>,
    /// Called domain selector (`calleddom`, range/enum: `0..255`).
    pub calleddom: Option<u8>,
}

impl<'a> T125Spec {
    /// Applies a single parsed `t125` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("callingdom", FieldVal::U64(v)) => {
                self.callingdom = Some(u8::try_from(*v).map_err(|_| "callingdom out of range")?);
            }
            ("calleddom", FieldVal::U64(v)) => {
                self.calleddom = Some(u8::try_from(*v).map_err(|_| "calleddom out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

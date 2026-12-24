//! ITU-T T.124 Generic Conference Control (GCC) (`t124`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T T.124 / MS-RDPBCGR. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ITU-T T.124 Generic Conference Control (GCC) (`t124`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct T124Spec<'a> {
    /// T.124 GCC object key (`key`, range/enum: `5 bytes`).
    pub key: Option<Vec<u8>>,
    /// H.221 non-standard key (`h221`, range/enum: `4 bytes`).
    pub h221: Option<&'a str>,
}

impl<'a> T124Spec<'a> {
    /// Applies a single parsed `t124` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("key", FieldVal::Bytes(v)) => self.key = Some(v.clone()),
            ("h221", FieldVal::Str(v)) => self.h221 = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

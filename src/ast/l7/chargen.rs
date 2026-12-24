//! Character Generator Protocol (`chargen`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 864 Character Generator Protocol (TCP/UDP 19). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Character Generator Protocol (`chargen`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChargenSpec<'a> {
    /// Generated ASCII character stream (`data`, range/enum: `0..1460B`).
    pub data: Option<&'a str>,
}

impl<'a> ChargenSpec<'a> {
    /// Applies a single parsed `chargen` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

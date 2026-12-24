//! Active Users (SYSTAT) (`systat`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 866 (<https://datatracker.ietf.org/doc/html/rfc866>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Active Users (SYSTAT) (`systat`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SystatSpec<'a> {
    /// Active user listing text (`response`, range/enum: `0..4096 bytes`).
    pub response: Option<&'a str>,
    /// Username field for structured line (`user`, range/enum: `0..64 bytes`).
    pub user: Option<&'a str>,
    /// Terminal identifier (`tty`, range/enum: `0..32 bytes`).
    pub tty: Option<&'a str>,
}

impl<'a> SystatSpec<'a> {
    /// Applies a single parsed `systat` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("response", FieldVal::Str(v)) => self.response = Some(*v),
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("tty", FieldVal::Str(v)) => self.tty = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

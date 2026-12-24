//! Finger User Information Protocol (`finger`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1288 Finger Protocol (TCP 79). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Finger User Information Protocol (`finger`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FingerSpec<'a> {
    /// Finger query string (CRLFs appended) (`query`, range/enum: `0..255B`).
    pub query: Option<&'a str>,
    /// Finger server response text (`response`, range/enum: `0..1400B`).
    pub response: Option<&'a str>,
}

impl<'a> FingerSpec<'a> {
    /// Applies a single parsed `finger` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("query", FieldVal::Str(v)) => self.query = Some(*v),
            ("response", FieldVal::Str(v)) => self.response = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

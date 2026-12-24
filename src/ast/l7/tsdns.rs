//! TeamSpeak 3 DNS (TSDNS) (`tsdns`) Abstract Syntax Tree definitions.
//!
//! Standard: TeamSpeak 3 TSDNS Server Specification (TCP 41144). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// TeamSpeak 3 DNS (TSDNS) (`tsdns`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TsdnsSpec<'a> {
    /// Requested virtual server hostname (`domain`, range/enum: `ASCII line`).
    pub domain: Option<&'a str>,
    /// Optional TSDNS reply address (`response`, range/enum: `host:port`).
    pub response: Option<&'a str>,
}

impl<'a> TsdnsSpec<'a> {
    /// Applies a single parsed `tsdns` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("domain", FieldVal::Str(v)) => self.domain = Some(*v),
            ("response", FieldVal::Str(v)) => self.response = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

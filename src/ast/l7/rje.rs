//! Remote Job Entry (RJE) (`rje`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 407 (<https://datatracker.ietf.org/doc/html/rfc407>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Remote Job Entry (RJE) (`rje`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RjeSpec<'a> {
    /// RFC 407 control command (`command`, range/enum: `USER|PASS|IN|OUT|STAT|ABORT|QUIT`).
    pub command: Option<&'a str>,
    /// Command argument (`argument`, range/enum: `0..256 bytes`).
    pub argument: Option<&'a str>,
    /// Optional 3-digit reply code (`status`, range/enum: `0..=999`).
    pub status: Option<u16>,
    /// Response or job line text (`text`, range/enum: `0..512 bytes`).
    pub text: Option<&'a str>,
}

impl<'a> RjeSpec<'a> {
    /// Applies a single parsed `rje` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("argument", FieldVal::Str(v)) => self.argument = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

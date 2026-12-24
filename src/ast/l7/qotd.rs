//! Quote of the Day (QOTD) (`qotd`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 865 (<https://datatracker.ietf.org/doc/html/rfc865>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Quote of the Day (QOTD) (`qotd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QotdSpec<'a> {
    /// ASCII quote text body per RFC 865 (`quote`, range/enum: `0..512 bytes`).
    pub quote: Option<&'a str>,
    /// Append trailing CRLF terminator (`crlf`, range/enum: `true|false`).
    pub crlf: Option<bool>,
}

impl<'a> QotdSpec<'a> {
    /// Applies a single parsed `qotd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("quote", FieldVal::Str(v)) => self.quote = Some(*v),
            ("crlf", FieldVal::Bool(v)) => self.crlf = Some(*v),
            ("crlf", FieldVal::Flag) => self.crlf = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

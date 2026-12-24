//! Daytime Protocol (`daytime`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 867 Daytime Protocol (TCP/UDP 13). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Daytime Protocol (`daytime`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DaytimeSpec<'a> {
    /// Human-readable ASCII date/time string (`timestr`, range/enum: `0..255B`).
    pub timestr: Option<&'a str>,
    /// Empty request vs timestamp response (`isrequest`, range/enum: `bool`).
    pub isrequest: Option<bool>,
}

impl<'a> DaytimeSpec<'a> {
    /// Applies a single parsed `daytime` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("timestr", FieldVal::Str(v)) => self.timestr = Some(*v),
            ("isrequest", FieldVal::Bool(v)) => self.isrequest = Some(*v),
            ("isrequest", FieldVal::Flag) => self.isrequest = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

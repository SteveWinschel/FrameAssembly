//! giFT Internet File Transfer (`gift`) Abstract Syntax Tree definitions.
//!
//! Standard: giFT Interface Protocol (Open Source spec, TCP 1213). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// giFT Internet File Transfer (`gift`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GiftSpec<'a> {
    /// giFT interface command verb (ATTACH, SEARCH, STATS, ADDSOURCE) (`command`, range/enum: `1..32 ASCII letters`).
    pub command: Option<&'a str>,
    /// Client application identifier argument (`client`, range/enum: `0..64 bytes`).
    pub client: Option<&'a str>,
    /// Client protocol version argument (`version`, range/enum: `0..32 bytes`).
    pub version: Option<&'a str>,
    /// Format as daemon response instead of client request (`response`, range/enum: `flag`).
    pub response: Option<bool>,
    /// Extra key(value) argument fragment before semicolon (`arg`, range/enum: `0..255 bytes`).
    pub arg: Option<&'a str>,
}

impl<'a> GiftSpec<'a> {
    /// Applies a single parsed `gift` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("client", FieldVal::Str(v)) => self.client = Some(*v),
            ("version", FieldVal::Str(v)) => self.version = Some(*v),
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("arg", FieldVal::Str(v)) => self.arg = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

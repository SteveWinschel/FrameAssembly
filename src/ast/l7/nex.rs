//! Nex Protocol (`nex`) Abstract Syntax Tree definitions.
//!
//! Standard: Nightfall Express (Nex) Spec (<https://nightfall.city/nex/info/specification.txt>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Nex Protocol (`nex`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NexSpec<'a> {
    /// Requested selector path terminated by LF (`selector`, range/enum: `0..1024 bytes`).
    pub selector: Option<&'a str>,
    /// Server gemtext/directory response body (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<&'a str>,
}

impl<'a> NexSpec<'a> {
    /// Applies a single parsed `nex` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("selector", FieldVal::Str(v)) => self.selector = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

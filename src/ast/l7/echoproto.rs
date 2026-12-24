//! Echo Protocol (`echoproto`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 862 Echo Protocol (TCP/UDP 7). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Echo Protocol (`echoproto`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EchoprotoSpec<'a> {
    /// Echoed payload bytes (`data`, range/enum: `0..1460B`).
    pub data: Option<Vec<u8>>,
    /// Printable ASCII echoed text (`text`, range/enum: `0..1460B`).
    pub text: Option<&'a str>,
    /// Echo request vs response direction (`isresponse`, range/enum: `bool`).
    pub isresponse: Option<bool>,
}

impl<'a> EchoprotoSpec<'a> {
    /// Applies a single parsed `echoproto` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            ("isresponse", FieldVal::Bool(v)) => self.isresponse = Some(*v),
            ("isresponse", FieldVal::Flag) => self.isresponse = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

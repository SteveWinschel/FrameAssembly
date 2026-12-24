//! Discard Protocol (`discard`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 863 Discard Protocol (TCP/UDP 9). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Discard Protocol (`discard`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscardSpec<'a> {
    /// Raw discarded payload bytes (`data`, range/enum: `0..1460B`).
    pub data: Option<Vec<u8>>,
    /// Printable ASCII payload text (`text`, range/enum: `0..1460B`).
    pub text: Option<&'a str>,
}

impl<'a> DiscardSpec<'a> {
    /// Applies a single parsed `discard` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

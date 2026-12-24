//! Android Debug Bridge Client-Server (`adbcs`) Abstract Syntax Tree definitions.
//!
//! Standard: Android ADB Host Server ASCII Protocol (TCP 5037). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Android Debug Bridge Client-Server (`adbcs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdbcsSpec<'a> {
    /// 4-digit ASCII hex payload length (`hexlen`, range/enum: `4B`).
    pub hexlen: Option<&'a str>,
    /// ADB client-server service request (`service`, range/enum: `0..1400B`).
    pub service: Option<&'a str>,
    /// Server response status prefix (`status`, range/enum: `OKAY|FAIL`).
    pub status: Option<&'a str>,
    /// Failure reason string (`failreason`, range/enum: `0..255B`).
    pub failreason: Option<&'a str>,
}

impl<'a> AdbcsSpec<'a> {
    /// Applies a single parsed `adbcs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hexlen", FieldVal::Str(v)) => self.hexlen = Some(*v),
            ("service", FieldVal::Str(v)) => self.service = Some(*v),
            ("status", FieldVal::Str(v)) => self.status = Some(*v),
            ("failreason", FieldVal::Str(v)) => self.failreason = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

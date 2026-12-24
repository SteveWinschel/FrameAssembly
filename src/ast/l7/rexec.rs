//! BSD Remote Process Execution Protocol (`rexec`) Abstract Syntax Tree definitions.
//!
//! Standard: BSD rexec Protocol (TCP 512). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// BSD Remote Process Execution Protocol (`rexec`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RexecSpec<'a> {
    /// ASCII secondary stderr TCP port (`stderrport`, range/enum: `0..5B`).
    pub stderrport: Option<&'a str>,
    /// Remote username (`username`, range/enum: `0..64B`).
    pub username: Option<&'a str>,
    /// Cleartext remote password (`password`, range/enum: `0..64B`).
    pub password: Option<&'a str>,
    /// Remote shell command string (`command`, range/enum: `0..1024B`).
    pub command: Option<&'a str>,
}

impl<'a> RexecSpec<'a> {
    /// Applies a single parsed `rexec` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("stderrport", FieldVal::Str(v)) => self.stderrport = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

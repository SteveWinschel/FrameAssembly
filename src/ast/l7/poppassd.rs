//! Eudora POP Password Change Protocol (`poppassd`) Abstract Syntax Tree definitions.
//!
//! Standard: poppassd de facto RFC spec (<https://www.ietf.org/archive/id/draft-gellens-password-00.txt>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Eudora POP Password Change Protocol (`poppassd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PoppassdSpec<'a> {
    /// poppassd command verb (`command`, range/enum: `user|pass|newpass|quit`).
    pub command: Option<&'a str>,
    /// Command argument (`value`, range/enum: `0..256 bytes`).
    pub value: Option<&'a str>,
    /// 3-digit reply code (200/300/500) (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Server reply text (`message`, range/enum: `0..512 bytes`).
    pub message: Option<&'a str>,
}

impl<'a> PoppassdSpec<'a> {
    /// Applies a single parsed `poppassd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

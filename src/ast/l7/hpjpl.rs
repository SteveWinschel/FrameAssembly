//! HP Printer Job Language (PJL) (`hpjpl`) Abstract Syntax Tree definitions.
//!
//! Standard: HP PJL Technical Reference Manual (<https://developers.hp.com/system/files/PJL_Technical_Reference_Manual.pdf>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// HP Printer Job Language (PJL) (`hpjpl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HpjplSpec<'a> {
    /// Prepend ESC%-12345X UEL marker (`uel`, range/enum: `true|false`).
    pub uel: Option<bool>,
    /// PJL command (`command`, range/enum: `INFO|INFO STATUS|SET|DEFAULT|RESET|JOB|EOJ|RDYMSG|ENTER|COMMENT`).
    pub command: Option<&'a str>,
    /// Variable or subcommand (`variable`, range/enum: `ASCII`).
    pub variable: Option<&'a str>,
    /// Assigned value (`value`, range/enum: `ASCII`).
    pub value: Option<&'a str>,
    /// Raw PJL line override (`raw`, range/enum: `0..4096 bytes`).
    pub raw: Option<&'a str>,
}

impl<'a> HpjplSpec<'a> {
    /// Applies a single parsed `hpjpl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("uel", FieldVal::Bool(v)) => self.uel = Some(*v),
            ("uel", FieldVal::Flag) => self.uel = Some(true),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("variable", FieldVal::Str(v)) => self.variable = Some(*v),
            ("value", FieldVal::Str(v)) => self.value = Some(*v),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

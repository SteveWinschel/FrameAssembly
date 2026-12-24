//! GDB Remote Serial Protocol (`gdb`) Abstract Syntax Tree definitions.
//!
//! Standard: GNU GDB Remote Serial Protocol (Appendix E). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// GDB Remote Serial Protocol (`gdb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GdbSpec<'a> {
    /// Optional leading '+' or '-' acknowledgement byte (`ackchar`, range/enum: `0..1 bytes`).
    pub ackchar: Option<&'a str>,
    /// GDB RSP packet payload between '$' and '#' (`command`, range/enum: `0..255 bytes`).
    pub command: Option<&'a str>,
    /// Override 2-hex-digit mod-256 checksum (auto-computed when empty) (`checksum`, range/enum: `0..2 hex chars`).
    pub checksum: Option<&'a str>,
}

impl<'a> GdbSpec<'a> {
    /// Applies a single parsed `gdb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ackchar", FieldVal::Str(v)) => self.ackchar = Some(*v),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("checksum", FieldVal::Str(v)) => self.checksum = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

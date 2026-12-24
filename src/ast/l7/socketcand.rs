//! Linux-CAN socketcand TCP Daemon (`socketcand`) Abstract Syntax Tree definitions.
//!
//! Standard: <https://github.com/linux-can/socketcand/blob/master/doc/protocol.md>. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Linux-CAN socketcand TCP Daemon (`socketcand`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SocketcandSpec<'a> {
    /// socketcand command (open, frame, add, send, list) (`cmd`, range/enum: `str`).
    pub cmd: Option<&'a str>,
    /// CAN interface name (`iface`, range/enum: `str`).
    pub iface: Option<&'a str>,
    /// Command arguments (`args`, range/enum: `str`).
    pub args: Option<&'a str>,
}

impl<'a> SocketcandSpec<'a> {
    /// Applies a single parsed `socketcand` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("iface", FieldVal::Str(v)) => self.iface = Some(*v),
            ("args", FieldVal::Str(v)) => self.args = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

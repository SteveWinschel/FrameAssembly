//! Erlang Distribution Protocol (`erldp`) Abstract Syntax Tree definitions.
//!
//! Standard: Erlang/OTP Distribution Protocol (TCP dynamic via EPMD). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Erlang Distribution Protocol (`erldp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErldpSpec<'a> {
    /// Handshake frame length (`length`, range/enum: `1..65535`).
    pub length: Option<u16>,
    /// Handshake tag ('n'=send_name) (`tag`, range/enum: `n|s|r|a`).
    pub tag: Option<&'a str>,
    /// Distribution protocol version (`version`, range/enum: `5..6`).
    pub version: Option<u16>,
    /// Node capability flags (`flags`, range/enum: `0..4294967295`).
    pub flags: Option<u32>,
    /// Erlang node name (`nodename`, range/enum: `1..255B`).
    pub nodename: Option<&'a str>,
}

impl<'a> ErldpSpec<'a> {
    /// Applies a single parsed `erldp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("tag", FieldVal::Str(v)) => self.tag = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u32::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("nodename", FieldVal::Str(v)) => self.nodename = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

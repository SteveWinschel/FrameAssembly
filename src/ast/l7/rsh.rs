//! BSD Remote Shell Protocol (rsh) (`rsh`) Abstract Syntax Tree definitions.
//!
//! Standard: BSD 4.2 rsh / rcmd Protocol (IANA TCP 514). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// BSD Remote Shell Protocol (rsh) (`rsh`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RshSpec<'a> {
    /// Secondary stderr TCP port (0=none) (`stderrport`, range/enum: `0..65535`).
    pub stderrport: Option<u16>,
    /// Client local username (`clientuser`, range/enum: `utf8`).
    pub clientuser: Option<&'a str>,
    /// Server target username (`serveruser`, range/enum: `utf8`).
    pub serveruser: Option<&'a str>,
    /// Remote shell command string (`command`, range/enum: `utf8`).
    pub command: Option<&'a str>,
    /// Optional stdin/stdout stream data (`streamdata`, range/enum: `utf8`).
    pub streamdata: Option<&'a str>,
    /// Prefix response with 0x00 OK or 0x01 error byte (`errbyte`, range/enum: `bool`).
    pub errbyte: bool,
    /// Error string when errbyte indicates failure (`errtext`, range/enum: `utf8`).
    pub errtext: Option<&'a str>,
    /// Omit trailing NUL for malformed testing (`noclientnul`, range/enum: `bool`).
    pub noclientnul: bool,
    /// Emit server-&gt;client stdout bytes (`stdoutmode`, range/enum: `bool`).
    pub stdoutmode: bool,
    /// Emit empty zero-port probe (`keepalive`, range/enum: `bool`).
    pub keepalive: bool,
}

impl<'a> RshSpec<'a> {
    /// Applies a single parsed `rsh` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("stderrport", FieldVal::U64(v)) => {
                self.stderrport = Some(u16::try_from(*v).map_err(|_| "stderrport out of range")?)
            }
            ("clientuser", FieldVal::Str(v)) => self.clientuser = Some(*v),
            ("serveruser", FieldVal::Str(v)) => self.serveruser = Some(*v),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("streamdata", FieldVal::Str(v)) => self.streamdata = Some(*v),
            ("errbyte", FieldVal::Flag) => self.errbyte = true,
            ("errtext", FieldVal::Str(v)) => self.errtext = Some(*v),
            ("noclientnul", FieldVal::Flag) => self.noclientnul = true,
            ("stdoutmode", FieldVal::Flag) => self.stdoutmode = true,
            ("keepalive", FieldVal::Flag) => self.keepalive = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

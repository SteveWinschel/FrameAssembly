//! UUCP Network Daemon (uucpd) (`uucp`) Abstract Syntax Tree definitions.
//!
//! Standard: IANA Port 540 / Taylor UUCP g-protocol spec (<https://www.airs.com/ian/uucp-doc/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// UUCP Network Daemon (uucpd) (`uucp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UucpSpec<'a> {
    /// Emit UUCP `Shere=<system>` handshake greeting (`shere`, range/enum: `true|false`).
    pub shere: Option<bool>,
    /// UUCP node/system name (`system`, range/enum: `1..64 bytes`).
    pub system: Option<&'a str>,
    /// Negotiated UUCP transport protocol letter (`protocol`, range/enum: `g|i|t|e|G|f`).
    pub protocol: Option<&'a str>,
    /// UUCP login username (`login`, range/enum: `0..64 bytes`).
    pub login: Option<&'a str>,
    /// UUCP login password (`password`, range/enum: `0..64 bytes`).
    pub password: Option<&'a str>,
    /// UUCP command string (R/S/E) (`command`, range/enum: `0..256 bytes`).
    pub command: Option<&'a str>,
}

impl<'a> UucpSpec<'a> {
    /// Applies a single parsed `uucp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("shere", FieldVal::Bool(v)) => self.shere = Some(*v),
            ("shere", FieldVal::Flag) => self.shere = Some(true),
            ("system", FieldVal::Str(v)) => self.system = Some(*v),
            ("protocol", FieldVal::Str(v)) => self.protocol = Some(*v),
            ("login", FieldVal::Str(v)) => self.login = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

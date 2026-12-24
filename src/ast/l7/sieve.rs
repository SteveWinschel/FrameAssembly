//! ManageSieve Mail Filter Management (`sieve`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5804 (<https://datatracker.ietf.org/doc/html/rfc5804>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ManageSieve Mail Filter Management (`sieve`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SieveSpec<'a> {
    /// ManageSieve command (`command`, range/enum: `CAPABILITY|STARTTLS|AUTHENTICATE|LISTSCRIPTS|GETSCRIPT|PUTSCRIPT|SETACTIVE|DELETESCRIPT|CHECKSCRIPT|RENAMESCRIPT|NOOP|LOGOUT`).
    pub command: Option<&'a str>,
    /// Sieve script name (`scriptname`, range/enum: `0..256 bytes`).
    pub scriptname: Option<&'a str>,
    /// Literal Sieve script contents (`script`, range/enum: `0..8192 bytes`).
    pub script: Option<&'a str>,
    /// SASL mechanism (`mechanism`, range/enum: `PLAIN|SCRAM-SHA-256|EXTERNAL`).
    pub mechanism: Option<&'a str>,
    /// Base64 SASL response (`authdata`, range/enum: `0..1024 bytes`).
    pub authdata: Option<&'a str>,
    /// Capability token (`capability`, range/enum: `0..512 bytes`).
    pub capability: Option<&'a str>,
    /// Server status word (`status`, range/enum: `OK|NO|BYE`).
    pub status: Option<&'a str>,
    /// Bracketed response code (`respcode`, range/enum: `ASCII`).
    pub respcode: Option<&'a str>,
    /// Quoted status message (`msg`, range/enum: `0..512 bytes`).
    pub msg: Option<&'a str>,
}

impl<'a> SieveSpec<'a> {
    /// Applies a single parsed `sieve` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("scriptname", FieldVal::Str(v)) => self.scriptname = Some(*v),
            ("script", FieldVal::Str(v)) => self.script = Some(*v),
            ("mechanism", FieldVal::Str(v)) => self.mechanism = Some(*v),
            ("authdata", FieldVal::Str(v)) => self.authdata = Some(*v),
            ("capability", FieldVal::Str(v)) => self.capability = Some(*v),
            ("status", FieldVal::Str(v)) => self.status = Some(*v),
            ("respcode", FieldVal::Str(v)) => self.respcode = Some(*v),
            ("msg", FieldVal::Str(v)) => self.msg = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

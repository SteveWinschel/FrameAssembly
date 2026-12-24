//! Identification Protocol (IDENT/AUTH) (`rfc1413`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1413 (<https://datatracker.ietf.org/doc/html/rfc1413>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Identification Protocol (IDENT/AUTH) (`rfc1413`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rfc1413Spec<'a> {
    /// Port on server host (`serverport`, range/enum: `1..=65535`).
    pub serverport: Option<u16>,
    /// Port on client host (`clientport`, range/enum: `1..=65535`).
    pub clientport: Option<u16>,
    /// Emit USERID/ERROR response instead of query (`response`, range/enum: `true|false`).
    pub response: Option<bool>,
    /// RFC 1413 response type (`resptype`, range/enum: `USERID|ERROR`).
    pub resptype: Option<&'a str>,
    /// Operating system token (`ostype`, range/enum: `ASCII`).
    pub ostype: Option<&'a str>,
    /// Returned user identifier (`userid`, range/enum: `ASCII`).
    pub userid: Option<&'a str>,
    /// RFC 1413 error code (`errortype`, range/enum: `INVALID-PORT|NO-USER|HIDDEN-USER|UNKNOWN-ERROR`).
    pub errortype: Option<&'a str>,
}

impl<'a> Rfc1413Spec<'a> {
    /// Applies a single parsed `rfc1413` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("serverport", FieldVal::U64(v)) => {
                self.serverport = Some(u16::try_from(*v).map_err(|_| "serverport out of range")?);
            }
            ("clientport", FieldVal::U64(v)) => {
                self.clientport = Some(u16::try_from(*v).map_err(|_| "clientport out of range")?);
            }
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("resptype", FieldVal::Str(v)) => self.resptype = Some(*v),
            ("ostype", FieldVal::Str(v)) => self.ostype = Some(*v),
            ("userid", FieldVal::Str(v)) => self.userid = Some(*v),
            ("errortype", FieldVal::Str(v)) => self.errortype = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

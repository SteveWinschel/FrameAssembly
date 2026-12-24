//! JSON Meta Application Protocol (JMAP) (`jmap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8620 (<https://datatracker.ietf.org/doc/html/rfc8620>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// JSON Meta Application Protocol (JMAP) (`jmap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JmapSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// JMAP endpoint path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// JMAP capability URN (`using`, range/enum: `URI`).
    pub using: Option<&'a str>,
    /// JMAP method name (`callname`, range/enum: `ASCII`).
    pub callname: Option<&'a str>,
    /// JMAP call correlation ID (`callid`, range/enum: `ASCII`).
    pub callid: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Full JMAP JSON override (`body`, range/enum: `JSON`).
    pub body: Option<&'a str>,
}

impl<'a> JmapSpec<'a> {
    /// Applies a single parsed `jmap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("using", FieldVal::Str(v)) => self.using = Some(*v),
            ("callname", FieldVal::Str(v)) => self.callname = Some(*v),
            ("callid", FieldVal::Str(v)) => self.callid = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

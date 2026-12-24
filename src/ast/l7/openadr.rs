//! OpenADR 2.0b / 3.0 (`openadr`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenADR 2.0b Profile Spec (<https://www.openadr.org/specification>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// OpenADR 2.0b / 3.0 (`openadr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenadrSpec<'a> {
    /// OpenADR profile version (`version`, range/enum: `2.0a|2.0b|3.0`).
    pub version: Option<&'a str>,
    /// HTTP method (`method`, range/enum: `GET|POST|PUT|DELETE`).
    pub method: Option<&'a str>,
    /// HTTP path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// OpenADR root message name (`oadrmsg`, range/enum: `ASCII`).
    pub oadrmsg: Option<&'a str>,
    /// requestID element (`reqid`, range/enum: `ASCII`).
    pub reqid: Option<&'a str>,
    /// Virtual End Node ID (`venid`, range/enum: `ASCII`).
    pub venid: Option<&'a str>,
    /// Virtual Top Node ID (`vtnid`, range/enum: `ASCII`).
    pub vtnid: Option<&'a str>,
    /// Demand response eventID (`eventid`, range/enum: `ASCII`).
    pub eventid: Option<&'a str>,
    /// HTTP status code for responses (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Full XML/JSON payload override (`body`, range/enum: `UTF-8`).
    pub body: Option<&'a str>,
}

impl<'a> OpenadrSpec<'a> {
    /// Applies a single parsed `openadr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::Str(v)) => self.version = Some(*v),
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("oadrmsg", FieldVal::Str(v)) => self.oadrmsg = Some(*v),
            ("reqid", FieldVal::Str(v)) => self.reqid = Some(*v),
            ("venid", FieldVal::Str(v)) => self.venid = Some(*v),
            ("vtnid", FieldVal::Str(v)) => self.vtnid = Some(*v),
            ("eventid", FieldVal::Str(v)) => self.eventid = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

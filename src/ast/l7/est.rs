//! Enrollment over Secure Transport (EST) (`est`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7030 (<https://datatracker.ietf.org/doc/html/rfc7030>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Enrollment over Secure Transport (EST) (`est`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EstSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// EST operation (`op`, range/enum: `cacerts|simpleenroll|simplereenroll|fullcmc|serverkeygen|csrattrs`).
    pub op: Option<&'a str>,
    /// Optional CA label segment (`label`, range/enum: `ASCII`).
    pub label: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Content-Type (application/pkcs10) (`contenttype`, range/enum: `MIME`).
    pub contenttype: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// PKCS#10 / PKCS#7 body (`body`, range/enum: `base64`).
    pub body: Option<&'a str>,
}

impl<'a> EstSpec<'a> {
    /// Applies a single parsed `est` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("op", FieldVal::Str(v)) => self.op = Some(*v),
            ("label", FieldVal::Str(v)) => self.label = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

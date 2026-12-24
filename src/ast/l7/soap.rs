//! SOAP 1.2 Envelope over HTTP (`soap`) Abstract Syntax Tree definitions.
//!
//! Standard: W3C SOAP Version 1.2 Part 1 (<https://www.w3.org/TR/soap12/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// SOAP 1.2 Envelope over HTTP (`soap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SoapSpec<'a> {
    /// SOAP envelope namespace version (`soapver`, range/enum: `1.1|1.2`).
    pub soapver: Option<&'a str>,
    /// SOAPAction / action parameter (`action`, range/enum: `URI`).
    pub action: Option<&'a str>,
    /// HTTP path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// SOAP Body inner XML (`bodyelem`, range/enum: `XML`).
    pub bodyelem: Option<&'a str>,
    /// SOAP Fault code (`faultcode`, range/enum: `ASCII`).
    pub faultcode: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
}

impl<'a> SoapSpec<'a> {
    /// Applies a single parsed `soap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("soapver", FieldVal::Str(v)) => self.soapver = Some(*v),
            ("action", FieldVal::Str(v)) => self.action = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("bodyelem", FieldVal::Str(v)) => self.bodyelem = Some(*v),
            ("faultcode", FieldVal::Str(v)) => self.faultcode = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

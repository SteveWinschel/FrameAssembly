//! Open Charge Point Interface (OCPI 2.2.1) (`ocpi`) Abstract Syntax Tree definitions.
//!
//! Standard: EVRoaming Foundation OCPI 2.2.1 (<https://github.com/ocpi/ocpi/tree/release-2.2.1-bugfixes>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Open Charge Point Interface (OCPI 2.2.1) (`ocpi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OcpiSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST|PUT|PATCH|DELETE`).
    pub method: Option<&'a str>,
    /// OCPI version segment (`ocpiversion`, range/enum: `2.1.1|2.2|2.2.1`).
    pub ocpiversion: Option<&'a str>,
    /// OCPI module (`module`, range/enum: `versions|credentials|locations|sessions|cdrs|tariffs|tokens|commands`).
    pub module: Option<&'a str>,
    /// OCPI country code (`country`, range/enum: `2-letter ISO`).
    pub country: Option<&'a str>,
    /// OCPI party ID (`partyid`, range/enum: `3-char ASCII`).
    pub partyid: Option<&'a str>,
    /// X-Request-ID header (`reqid`, range/enum: `ASCII`).
    pub reqid: Option<&'a str>,
    /// Authorization Token value (`token`, range/enum: `ASCII`).
    pub token: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// OCPI JSON response/request body (`body`, range/enum: `JSON`).
    pub body: Option<&'a str>,
}

impl<'a> OcpiSpec<'a> {
    /// Applies a single parsed `ocpi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("ocpiversion", FieldVal::Str(v)) => self.ocpiversion = Some(*v),
            ("module", FieldVal::Str(v)) => self.module = Some(*v),
            ("country", FieldVal::Str(v)) => self.country = Some(*v),
            ("partyid", FieldVal::Str(v)) => self.partyid = Some(*v),
            ("reqid", FieldVal::Str(v)) => self.reqid = Some(*v),
            ("token", FieldVal::Str(v)) => self.token = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

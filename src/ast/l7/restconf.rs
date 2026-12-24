//! RESTCONF (YANG over HTTP) (`restconf`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8040 (<https://datatracker.ietf.org/doc/html/rfc8040>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// RESTCONF (YANG over HTTP) (`restconf`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestconfSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD`).
    pub method: Option<&'a str>,
    /// RESTCONF root segment (`datastore`, range/enum: `data|operations|yang-library-version`).
    pub datastore: Option<&'a str>,
    /// YANG resource identifier (`resource`, range/enum: `ASCII`).
    pub resource: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Content/Accept media type (`mediatype`, range/enum: `application/yang-data+json|application/yang-data+xml`).
    pub mediatype: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// YANG payload body (`body`, range/enum: `JSON/XML`).
    pub body: Option<&'a str>,
}

impl<'a> RestconfSpec<'a> {
    /// Applies a single parsed `restconf` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("datastore", FieldVal::Str(v)) => self.datastore = Some(*v),
            ("resource", FieldVal::Str(v)) => self.resource = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("mediatype", FieldVal::Str(v)) => self.mediatype = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

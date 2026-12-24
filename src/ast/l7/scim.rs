//! SCIM 2.0 Identity Provisioning (`scim`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7644 (<https://datatracker.ietf.org/doc/html/rfc7644>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// SCIM 2.0 Identity Provisioning (`scim`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScimSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST|PUT|PATCH|DELETE`).
    pub method: Option<&'a str>,
    /// SCIM resource type (`resource`, range/enum: `Users|Groups|Schemas|ServiceProviderConfig`).
    pub resource: Option<&'a str>,
    /// Optional resource ID (`scimid`, range/enum: `ASCII`).
    pub scimid: Option<&'a str>,
    /// Optional filter query (`resfilter`, range/enum: `ASCII`).
    pub resfilter: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// SCIM JSON body (`body`, range/enum: `JSON`).
    pub body: Option<&'a str>,
}

impl<'a> ScimSpec<'a> {
    /// Applies a single parsed `scim` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("resource", FieldVal::Str(v)) => self.resource = Some(*v),
            ("scimid", FieldVal::Str(v)) => self.scimid = Some(*v),
            ("resfilter", FieldVal::Str(v)) => self.resfilter = Some(*v),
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

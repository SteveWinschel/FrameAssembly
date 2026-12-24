//! CardDAV vCard Extensions (`carddav`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6352 (<https://datatracker.ietf.org/doc/html/rfc6352>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// CardDAV vCard Extensions (`carddav`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CarddavSpec<'a> {
    /// CardDAV method (`method`, range/enum: `REPORT|PUT|GET|DELETE`).
    pub method: Option<&'a str>,
    /// Addressbook path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Depth header (`depth`, range/enum: `0|1`).
    pub depth: Option<&'a str>,
    /// Addressbook name (`addressbook`, range/enum: `ASCII`).
    pub addressbook: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// CardDAV XML or vCard body (`body`, range/enum: `XML/vCard`).
    pub body: Option<&'a str>,
}

impl<'a> CarddavSpec<'a> {
    /// Applies a single parsed `carddav` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("depth", FieldVal::Str(v)) => self.depth = Some(*v),
            ("addressbook", FieldVal::Str(v)) => self.addressbook = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

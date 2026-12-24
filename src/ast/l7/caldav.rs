//! CalDAV Calendaring Extensions (`caldav`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4791 (<https://datatracker.ietf.org/doc/html/rfc4791>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// CalDAV Calendaring Extensions (`caldav`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CaldavSpec<'a> {
    /// CalDAV method (`method`, range/enum: `REPORT|MKCALENDAR|PUT|GET|DELETE`).
    pub method: Option<&'a str>,
    /// Calendar resource path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Depth header (`depth`, range/enum: `0|1`).
    pub depth: Option<&'a str>,
    /// Calendar collection name (`calendar`, range/enum: `ASCII`).
    pub calendar: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// CalDAV XML or text/calendar body (`body`, range/enum: `XML/iCal`).
    pub body: Option<&'a str>,
}

impl<'a> CaldavSpec<'a> {
    /// Applies a single parsed `caldav` modifier onto this specification.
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
            ("calendar", FieldVal::Str(v)) => self.calendar = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

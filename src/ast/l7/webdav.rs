//! WebDAV HTTP Extensions (`webdav`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4918 (<https://datatracker.ietf.org/doc/html/rfc4918>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// WebDAV HTTP Extensions (`webdav`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebdavSpec<'a> {
    /// WebDAV HTTP method (`method`, range/enum: `PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK`).
    pub method: Option<&'a str>,
    /// Target WebDAV collection/resource (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Depth header (`depth`, range/enum: `0|1|infinity`).
    pub depth: Option<&'a str>,
    /// Destination header for COPY/MOVE (`destination`, range/enum: `URI`).
    pub destination: Option<&'a str>,
    /// Overwrite header (`overwrite`, range/enum: `T|F`).
    pub overwrite: Option<&'a str>,
    /// Lock-Token header (`locktoken`, range/enum: `URI`).
    pub locktoken: Option<&'a str>,
    /// HTTP status (207 Multi-Status) (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// DAV XML body (`body`, range/enum: `XML`).
    pub body: Option<&'a str>,
}

impl<'a> WebdavSpec<'a> {
    /// Applies a single parsed `webdav` modifier onto this specification.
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
            ("destination", FieldVal::Str(v)) => self.destination = Some(*v),
            ("overwrite", FieldVal::Str(v)) => self.overwrite = Some(*v),
            ("locktoken", FieldVal::Str(v)) => self.locktoken = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Server-Based Certificate Validation Protocol (SCVP) (`scvp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5055 (<https://datatracker.ietf.org/doc/html/rfc5055>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Server-Based Certificate Validation Protocol (SCVP) (`scvp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScvpSpec<'a> {
    /// HTTP method (`method`, range/enum: `POST`).
    pub method: Option<&'a str>,
    /// SCVP endpoint path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// SCVP MIME type (`contenttype`, range/enum: `application/scvp-cv-request|application/scvp-cv-response|application/scvp-vp-request`).
    pub contenttype: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// DER SCVP payload bytes (`reqder`, range/enum: `0..4096 bytes`).
    pub reqder: Option<Vec<u8>>,
}

impl<'a> ScvpSpec<'a> {
    /// Applies a single parsed `scvp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("reqder", FieldVal::Bytes(v)) => self.reqder = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

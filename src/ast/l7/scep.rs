//! Simple Certificate Enrollment Protocol (SCEP) (`scep`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8894 (<https://datatracker.ietf.org/doc/html/rfc8894>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Simple Certificate Enrollment Protocol (SCEP) (`scep`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScepSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// SCEP operation (`operation`, range/enum: `GetCACaps|GetCACert|PKIOperation|GetNextCACert`).
    pub operation: Option<&'a str>,
    /// Optional message query param (`message`, range/enum: `ASCII`).
    pub message: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// application/x-pki-message (`contenttype`, range/enum: `MIME`).
    pub contenttype: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// DER CMS pkiMessage body (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> ScepSpec<'a> {
    /// Applies a single parsed `scep` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("operation", FieldVal::Str(v)) => self.operation = Some(*v),
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

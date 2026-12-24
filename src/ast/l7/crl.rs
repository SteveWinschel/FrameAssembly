//! X.509 Certificate Revocation List (HTTP CRL) (`crl`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5280 §5 (<https://datatracker.ietf.org/doc/html/rfc5280>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// X.509 Certificate Revocation List (HTTP CRL) (`crl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CrlSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET`).
    pub method: Option<&'a str>,
    /// CRL distribution point path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP status code (200) (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// DER CertificateList bytes for response (`crlder`, range/enum: `0..4096 bytes`).
    pub crlder: Option<Vec<u8>>,
}

impl<'a> CrlSpec<'a> {
    /// Applies a single parsed `crl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("crlder", FieldVal::Bytes(v)) => self.crlder = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

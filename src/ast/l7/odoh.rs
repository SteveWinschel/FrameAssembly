//! Oblivious DNS over HTTPS (ODoH) (`odoh`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 9230 (<https://datatracker.ietf.org/doc/html/rfc9230>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Oblivious DNS over HTTPS (ODoH) (`odoh`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OdohSpec<'a> {
    /// HTTP method (`method`, range/enum: `POST`).
    pub method: Option<&'a str>,
    /// ODoH target path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// 1=Query, 2=Response (`msgtype`, range/enum: `1..=2`).
    pub msgtype: Option<u8>,
    /// ObliviousDoHKeyConfig SHA-256 key ID (`keyid`, range/enum: `0..64 bytes`).
    pub keyid: Option<Vec<u8>>,
    /// HPKE-encrypted DNS message bytes (`encrypted`, range/enum: `0..4096 bytes`).
    pub encrypted: Option<Vec<u8>>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
}

impl<'a> OdohSpec<'a> {
    /// Applies a single parsed `odoh` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("keyid", FieldVal::Bytes(v)) => self.keyid = Some(v.clone()),
            ("encrypted", FieldVal::Bytes(v)) => self.encrypted = Some(v.clone()),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

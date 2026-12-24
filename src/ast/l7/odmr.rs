//! On-Demand Mail Relay (ODMR) (`odmr`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2645 (<https://datatracker.ietf.org/doc/html/rfc2645>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// On-Demand Mail Relay (ODMR) (`odmr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OdmrSpec<'a> {
    /// ODMR command verb (`command`, range/enum: `EHLO|AUTH|ATRN|QUIT`).
    pub command: Option<&'a str>,
    /// Requested mail domain list (`domain`, range/enum: `0..255 bytes`).
    pub domain: Option<&'a str>,
    /// SASL mechanism for AUTH (`mechanism`, range/enum: `CRAM-MD5|PLAIN|LOGIN`).
    pub mechanism: Option<&'a str>,
    /// SASL credential payload (`authdata`, range/enum: `0..1024 bytes`).
    pub authdata: Option<&'a str>,
    /// 3-digit reply code (e.g. 250) (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Reply text (`message`, range/enum: `0..512 bytes`).
    pub message: Option<&'a str>,
}

impl<'a> OdmrSpec<'a> {
    /// Applies a single parsed `odmr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("domain", FieldVal::Str(v)) => self.domain = Some(*v),
            ("mechanism", FieldVal::Str(v)) => self.mechanism = Some(*v),
            ("authdata", FieldVal::Str(v)) => self.authdata = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

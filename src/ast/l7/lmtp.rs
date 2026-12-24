//! Local Mail Transfer Protocol (LMTP) (`lmtp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2033 (<https://datatracker.ietf.org/doc/html/rfc2033>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Local Mail Transfer Protocol (LMTP) (`lmtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LmtpSpec<'a> {
    /// LMTP verb (uses LHLO per RFC 2033) (`command`, range/enum: `LHLO|MAIL|RCPT|DATA|RSET|NOOP|QUIT`).
    pub command: Option<&'a str>,
    /// LHLO domain argument (`domain`, range/enum: `0..255 bytes`).
    pub domain: Option<&'a str>,
    /// MAIL FROM address (`mailfrom`, range/enum: `0..256 bytes`).
    pub mailfrom: Option<&'a str>,
    /// RCPT TO address (`rcptto`, range/enum: `0..256 bytes`).
    pub rcptto: Option<&'a str>,
    /// RFC 5322 message content (`data`, range/enum: `0..8192 bytes`).
    pub data: Option<&'a str>,
    /// 3-digit reply code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Reply text (`message`, range/enum: `0..512 bytes`).
    pub message: Option<&'a str>,
}

impl<'a> LmtpSpec<'a> {
    /// Applies a single parsed `lmtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("domain", FieldVal::Str(v)) => self.domain = Some(*v),
            ("mailfrom", FieldVal::Str(v)) => self.mailfrom = Some(*v),
            ("rcptto", FieldVal::Str(v)) => self.rcptto = Some(*v),
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

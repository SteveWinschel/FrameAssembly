//! Referral Whois (RWhois v1.5) (`rwhois`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2167 (<https://datatracker.ietf.org/doc/html/rfc2167>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Referral Whois (RWhois v1.5) (`rwhois`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RwhoisSpec<'a> {
    /// Optional RWhois directive (`directive`, range/enum: `-rwhois|-limit|-holdconnect|-forward|-display|-soa|-status|-quit`).
    pub directive: Option<&'a str>,
    /// Search query expression (`query`, range/enum: `ASCII`).
    pub query: Option<&'a str>,
    /// Optional object class filter (`objclass`, range/enum: `ASCII`).
    pub objclass: Option<&'a str>,
    /// Authority area name (`autharea`, range/enum: `ASCII`).
    pub autharea: Option<&'a str>,
    /// Max hit count directive (`limit`, range/enum: `0..2^32-1`).
    pub limit: Option<u32>,
    /// Response status line (e.g. %ok, %error) (`status`, range/enum: `ASCII`).
    pub status: Option<&'a str>,
    /// %referral URI (`referral`, range/enum: `ASCII`).
    pub referral: Option<&'a str>,
    /// Response attribute lines (`response`, range/enum: `UTF-8`).
    pub response: Option<&'a str>,
}

impl<'a> RwhoisSpec<'a> {
    /// Applies a single parsed `rwhois` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("directive", FieldVal::Str(v)) => self.directive = Some(*v),
            ("query", FieldVal::Str(v)) => self.query = Some(*v),
            ("objclass", FieldVal::Str(v)) => self.objclass = Some(*v),
            ("autharea", FieldVal::Str(v)) => self.autharea = Some(*v),
            ("limit", FieldVal::U64(v)) => {
                self.limit = Some(u32::try_from(*v).map_err(|_| "limit out of range")?);
            }
            ("status", FieldVal::Str(v)) => self.status = Some(*v),
            ("referral", FieldVal::Str(v)) => self.referral = Some(*v),
            ("response", FieldVal::Str(v)) => self.response = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

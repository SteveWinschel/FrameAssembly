//! Spartan Protocol (`spartan`) Abstract Syntax Tree definitions.
//!
//! Standard: Spartan Protocol Specification (<https://spartan.mozz.us/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Spartan Protocol (`spartan`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpartanSpec<'a> {
    /// Target server hostname (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Absolute resource path (`path`, range/enum: `ASCII`).
    pub path: Option<&'a str>,
    /// Upload data block length (`contentlen`, range/enum: `0..2^32-1`).
    pub contentlen: Option<u32>,
    /// Response status digit (2=ok, 3=redir, 4=client, 5=server) (`status`, range/enum: `0..=5`).
    pub status: Option<u8>,
    /// MIME type or redirect URL (`meta`, range/enum: `0..1024 bytes`).
    pub meta: Option<&'a str>,
    /// Request upload or response body (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<&'a str>,
}

impl<'a> SpartanSpec<'a> {
    /// Applies a single parsed `spartan` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("contentlen", FieldVal::U64(v)) => {
                self.contentlen = Some(u32::try_from(*v).map_err(|_| "contentlen out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("meta", FieldVal::Str(v)) => self.meta = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

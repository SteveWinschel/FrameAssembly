//! Laplink (`laplink`) Abstract Syntax Tree definitions.
//!
//! Standard: Laplink Gold/PCsync Wire Protocol (IANA TCP/UDP 1547). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Laplink (`laplink`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LaplinkSpec<'a> {
    /// Laplink TCP/UDP ident header value (default 0xFF08C200) (`ident`, range/enum: `0..4294967295`).
    pub ident: Option<u32>,
    /// Host machine name in UDP discovery packet (`hostname`, range/enum: `0..64 bytes`).
    pub hostname: Option<&'a str>,
}

impl<'a> LaplinkSpec<'a> {
    /// Applies a single parsed `laplink` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u32::try_from(*v).map_err(|_| "ident out of range")?);
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

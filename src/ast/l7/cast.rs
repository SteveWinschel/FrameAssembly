//! CAST Client Control Protocol (`cast`) Abstract Syntax Tree definitions.
//!
//! Standard: Open CAST Client Control Protocol (TCP 4224). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// CAST Client Control Protocol (`cast`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CastSpec {
    /// Message length excluding length field (`datalen`, range/enum: `0..65535`).
    pub datalen: Option<u32>,
    /// Header marker word (`marker`, range/enum: `0..4294967295`).
    pub marker: Option<u32>,
    /// CAST message identifier (`msgid`, range/enum: `0..4294967295`).
    pub msgid: Option<u32>,
    /// Protocol version field (`version`, range/enum: `0..4294967295`).
    pub version: Option<u32>,
    /// Message body bytes (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> CastSpec {
    /// Applies a single parsed `cast` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u32::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("marker", FieldVal::U64(v)) => {
                self.marker = Some(u32::try_from(*v).map_err(|_| "marker out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

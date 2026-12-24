//! ZeroMQ Message Transport Protocol (ZMTP 3.x) (`zmtp`) Abstract Syntax Tree definitions.
//!
//! Standard: ZeroMQ RFC 23/37 (ZMTP 3.0/3.1). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZeroMQ Message Transport Protocol (ZMTP 3.x) (`zmtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZmtpSpec<'a> {
    /// ZMTP greeting signature prefix (`sigprefix`, range/enum: `0xff`).
    pub sigprefix: Option<u8>,
    /// ZMTP greeting signature suffix (`sigsuffix`, range/enum: `0x7f`).
    pub sigsuffix: Option<u8>,
    /// ZMTP major version (`major`, range/enum: `1..3`).
    pub major: Option<u8>,
    /// ZMTP minor version (`minor`, range/enum: `0..255`).
    pub minor: Option<u8>,
    /// Security mechanism (NULL/PLAIN/CURVE) (`mechanism`, range/enum: `20-byte padded ASCII`).
    pub mechanism: Option<&'a str>,
    /// as-server flag (`asserver`, range/enum: `true|false`).
    pub asserver: Option<bool>,
    /// Frame flags (MORE/LONG/COMMAND) (`flags`, range/enum: `0..7`).
    pub flags: Option<u8>,
    /// Optional frame body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ZmtpSpec<'a> {
    /// Applies a single parsed `zmtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sigprefix", FieldVal::U64(v)) => {
                self.sigprefix = Some(u8::try_from(*v).map_err(|_| "sigprefix out of range")?);
            }
            ("sigsuffix", FieldVal::U64(v)) => {
                self.sigsuffix = Some(u8::try_from(*v).map_err(|_| "sigsuffix out of range")?);
            }
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u8::try_from(*v).map_err(|_| "major out of range")?);
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u8::try_from(*v).map_err(|_| "minor out of range")?);
            }
            ("mechanism", FieldVal::Str(v)) => self.mechanism = Some(*v),
            ("asserver", FieldVal::Bool(v)) => self.asserver = Some(*v),
            ("asserver", FieldVal::Flag) => self.asserver = Some(true),
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

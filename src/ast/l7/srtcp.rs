//! Secure RTCP (RFC 3711 SRTCP) (`srtcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3711 (The Secure Real-time Transport Protocol - SRTCP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Secure RTCP (RFC 3711 SRTCP) (`srtcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SrtcpSpec {
    /// SRTCP E (encryption) flag (`encrypted`, range/enum: `true|false`).
    pub encrypted: Option<bool>,
    /// 31-bit SRTCP packet index (`index`, range/enum: `0..2147483647`).
    pub index: Option<u32>,
    /// Optional Master Key Identifier (`mki`, range/enum: `bytes`).
    pub mki: Option<Vec<u8>>,
    /// HMAC-SHA1 authentication tag (`authtag`, range/enum: `10 bytes`).
    pub authtag: Option<Vec<u8>>,
    /// Encrypted/authenticated RTCP payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SrtcpSpec {
    /// Applies a single parsed `srtcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("encrypted", FieldVal::Bool(v)) => self.encrypted = Some(*v),
            ("encrypted", FieldVal::Flag) => self.encrypted = Some(true),
            ("index", FieldVal::U64(v)) => {
                self.index = Some(u32::try_from(*v).map_err(|_| "index out of range")?);
            }
            ("mki", FieldVal::Bytes(v)) => self.mki = Some(v.clone()),
            ("authtag", FieldVal::Bytes(v)) => self.authtag = Some(v.clone()),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

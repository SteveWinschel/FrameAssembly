//! IP Encapsulation Header (RFC 1241) (`rfc1241encap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1241 (IANA 98). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// IP Encapsulation Header (RFC 1241) (`rfc1241encap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rfc1241encapSpec {
    /// Encapsulation version (1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Header length in octets (8) (`hdrlen`, range/enum: `8..15`).
    pub hdrlen: Option<u8>,
    /// Message type (1=Data, 2=Error) (`mtype`, range/enum: `1..2`).
    pub mtype: Option<u8>,
    /// Error reason code (`reason`, range/enum: `0..15`).
    pub reason: Option<u8>,
    /// One's complement header checksum (auto when 0) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Tunnel flow identifier (`flowid`, range/enum: `0..4294967295`).
    pub flowid: Option<u32>,
}

impl<'a> Rfc1241encapSpec {
    /// Applies a single parsed `rfc1241encap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("mtype", FieldVal::U64(v)) => {
                self.mtype = Some(u8::try_from(*v).map_err(|_| "mtype out of range")?);
            }
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u8::try_from(*v).map_err(|_| "reason out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("flowid", FieldVal::U64(v)) => {
                self.flowid = Some(u32::try_from(*v).map_err(|_| "flowid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

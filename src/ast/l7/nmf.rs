//! .NET Message Framing Protocol (NMF / MC-NMF) (`nmf`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft (MC-NMF). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// .NET Message Framing Protocol (NMF / MC-NMF) (`nmf`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NmfSpec<'a> {
    /// VersionRecord major version (`major`, range/enum: `1..=255`).
    pub major: Option<u8>,
    /// VersionRecord minor version (`minor`, range/enum: `0..=255`).
    pub minor: Option<u8>,
    /// ModeRecord framing mode (2=Duplex) (`mode`, range/enum: `singletonunsized|duplex|simplex|singletonsized|u8`).
    pub mode: Option<&'a str>,
    /// Optional ViaRecord URI (`via`, range/enum: `0..=256 ASCII`).
    pub via: Option<&'a str>,
    /// Optional EncodingRecord code (0=UTF-8 SOAP, 7=Binary) (`encoding`, range/enum: `0..=8`).
    pub encoding: Option<u8>,
    /// Optional UpgradeRequestRecord protocol name (`upgrade`, range/enum: `0..=128 ASCII`).
    pub upgrade: Option<&'a str>,
    /// Include PreambleEndRecord (0x0C) (`endpreamble`, range/enum: `true|false`).
    pub endpreamble: Option<bool>,
    /// Optional SizedEnvelopeRecord length (`sizedlen`, range/enum: `0..=65535`).
    pub sizedlen: Option<u32>,
    /// Envelope payload bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
    /// Starting record type override (`recordtype`, range/enum: `0..=12`).
    pub recordtype: Option<u8>,
}

impl<'a> NmfSpec<'a> {
    /// Applies a single parsed `nmf` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u8::try_from(*v).map_err(|_| "major out of range")?)
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u8::try_from(*v).map_err(|_| "minor out of range")?)
            }
            ("mode", FieldVal::Str(v)) => self.mode = Some(*v),
            ("via", FieldVal::Str(v)) => self.via = Some(*v),
            ("encoding", FieldVal::U64(v)) => {
                self.encoding = Some(u8::try_from(*v).map_err(|_| "encoding out of range")?)
            }
            ("upgrade", FieldVal::Str(v)) => self.upgrade = Some(*v),
            ("endpreamble", FieldVal::Bool(v)) => self.endpreamble = Some(*v),
            ("endpreamble", FieldVal::Flag) => self.endpreamble = Some(true),
            ("sizedlen", FieldVal::U64(v)) => {
                self.sizedlen = Some(u32::try_from(*v).map_err(|_| "sizedlen out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("recordtype", FieldVal::U64(v)) => {
                self.recordtype = Some(u8::try_from(*v).map_err(|_| "recordtype out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! ISO 8473 Connectionless Network Protocol (CLNP) (`clnp`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO/IEC 8473-1 / X.233 / RFC 1070. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ISO 8473 Connectionless Network Protocol (CLNP) (`clnp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClnpSpec {
    /// Network Layer Protocol ID (0x81 = CLNP) (`nlpid`, range/enum: `0x81..0x81`).
    pub nlpid: Option<u8>,
    /// Header length indicator in octets (`hdrlen`, range/enum: `9..254`).
    pub hdrlen: Option<u8>,
    /// CLNP version (1) (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// Lifetime in 500ms units (`lifetime`, range/enum: `0..255`).
    pub lifetime: Option<u8>,
    /// Segmentation permitted flag (`sp`, range/enum: `bool`).
    pub sp: Option<bool>,
    /// More segments flag (`moreseg`, range/enum: `bool`).
    pub moreseg: Option<bool>,
    /// Error report flag (`er`, range/enum: `bool`).
    pub er: Option<bool>,
    /// PDU type (0x1C=DT Data, 0x01=ER Error) (`pdutype`, range/enum: `0..31`).
    pub pdutype: Option<u8>,
    /// Segment length (`seglen`, range/enum: `9..65535`).
    pub seglen: Option<u16>,
    /// Fletcher checksum (0 = omitted) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Destination NSAP address (`dstnsap`, range/enum: `1..20 bytes`).
    pub dstnsap: Option<Vec<u8>>,
    /// Source NSAP address (`srcnsap`, range/enum: `1..20 bytes`).
    pub srcnsap: Option<Vec<u8>>,
    /// Data unit identifier (when sp=true) (`duid`, range/enum: `0..65535`).
    pub duid: Option<u16>,
    /// Segment offset (when sp=true) (`segoff`, range/enum: `0..65535`).
    pub segoff: Option<u16>,
    /// Total length (when sp=true) (`totallen`, range/enum: `0..65535`).
    pub totallen: Option<u16>,
}

impl<'a> ClnpSpec {
    /// Applies a single parsed `clnp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nlpid", FieldVal::U64(v)) => {
                self.nlpid = Some(u8::try_from(*v).map_err(|_| "nlpid out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u8::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            ("sp", FieldVal::Bool(v)) => self.sp = Some(*v),
            ("sp", FieldVal::Flag) => self.sp = Some(true),
            ("moreseg", FieldVal::Bool(v)) => self.moreseg = Some(*v),
            ("moreseg", FieldVal::Flag) => self.moreseg = Some(true),
            ("er", FieldVal::Bool(v)) => self.er = Some(*v),
            ("er", FieldVal::Flag) => self.er = Some(true),
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("seglen", FieldVal::U64(v)) => {
                self.seglen = Some(u16::try_from(*v).map_err(|_| "seglen out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("dstnsap", FieldVal::Bytes(v)) => self.dstnsap = Some(v.clone()),
            ("srcnsap", FieldVal::Bytes(v)) => self.srcnsap = Some(v.clone()),
            ("duid", FieldVal::U64(v)) => {
                self.duid = Some(u16::try_from(*v).map_err(|_| "duid out of range")?)
            }
            ("segoff", FieldVal::U64(v)) => {
                self.segoff = Some(u16::try_from(*v).map_err(|_| "segoff out of range")?)
            }
            ("totallen", FieldVal::U64(v)) => {
                self.totallen = Some(u16::try_from(*v).map_err(|_| "totallen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

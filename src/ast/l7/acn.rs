//! Architecture for Control Networks (sACN/SDT) (`acn`) Abstract Syntax Tree definitions.
//!
//! Standard: ANSI E1.17 ACN / E1.31 sACN (UDP 5568). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Architecture for Control Networks (sACN/SDT) (`acn`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AcnSpec<'a> {
    /// RLP preamble size (`preamble`, range/enum: `0..65535`).
    pub preamble: Option<u16>,
    /// RLP postamble size (`postamble`, range/enum: `0..65535`).
    pub postamble: Option<u16>,
    /// ACN packet identifier (NUL-padded 12B) (`acnpid`, range/enum: `12B`).
    pub acnpid: Option<&'a str>,
    /// High nibble flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// 12-bit root layer PDU length (`pdulen`, range/enum: `0..4095`).
    pub pdulen: Option<u16>,
    /// Root vector (4=E1.31 data) (`vector`, range/enum: `0..4294967295`).
    pub vector: Option<u32>,
    /// 16-byte Component Identifier UUID (`cid`, range/enum: `16B`).
    pub cid: Option<Vec<u8>>,
    /// Framing/DMP/DMX sub-PDU (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> AcnSpec<'a> {
    /// Applies a single parsed `acn` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("preamble", FieldVal::U64(v)) => {
                self.preamble = Some(u16::try_from(*v).map_err(|_| "preamble out of range")?);
            }
            ("postamble", FieldVal::U64(v)) => {
                self.postamble = Some(u16::try_from(*v).map_err(|_| "postamble out of range")?);
            }
            ("acnpid", FieldVal::Str(v)) => self.acnpid = Some(*v),
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("pdulen", FieldVal::U64(v)) => {
                self.pdulen = Some(u16::try_from(*v).map_err(|_| "pdulen out of range")?);
            }
            ("vector", FieldVal::U64(v)) => {
                self.vector = Some(u32::try_from(*v).map_err(|_| "vector out of range")?);
            }
            ("cid", FieldVal::Bytes(v)) => self.cid = Some(v.clone()),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

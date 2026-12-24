//! Core-Based Trees (CBTv2) Multicast Routing (`cbt`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2189 (IANA 7). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Core-Based Trees (CBTv2) Multicast Routing (`cbt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CbtSpec {
    /// CBT version (2 per RFC 2189) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// CBT packet type (0=Hello, 1=JoinReq, 2=JoinAck, 3=Quit, 4=Flush, 5=EchoReq, 6=EchoRep) (`mtype`, range/enum: `0..255`).
    pub mtype: Option<u8>,
    /// Reserved field (`reserved`, range/enum: `0..65535`).
    pub reserved: Option<u16>,
    /// One's complement checksum (auto when 0) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Message-specific CBT fields/group addresses (`cbtdata`, range/enum: `bytes`).
    pub cbtdata: Option<Vec<u8>>,
}

impl<'a> CbtSpec {
    /// Applies a single parsed `cbt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("mtype", FieldVal::U64(v)) => {
                self.mtype = Some(u8::try_from(*v).map_err(|_| "mtype out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u16::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("cbtdata", FieldVal::Bytes(v)) => self.cbtdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

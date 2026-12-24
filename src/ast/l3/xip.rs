//! eXpressive Internet Protocol (XIP, 0xC0DE) (`xip`) Abstract Syntax Tree definitions.
//!
//! Standard: CMU XIA / XIP (EtherType 0xC0DE). Layer: `L3` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// eXpressive Internet Protocol (XIP, 0xC0DE) (`xip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XipSpec {
    /// XIP version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Next header protocol (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Payload length (`paylen`, range/enum: `0..65535`).
    pub paylen: Option<u16>,
    /// Hop limit (`hlim`, range/enum: `0..255`).
    pub hlim: Option<u8>,
    /// DAG/payload bytes (`xipdata`, range/enum: `bytes`).
    pub xipdata: Option<Vec<u8>>,
}

impl<'a> XipSpec {
    /// Applies a single parsed `xip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?);
            }
            ("hlim", FieldVal::U64(v)) => {
                self.hlim = Some(u8::try_from(*v).map_err(|_| "hlim out of range")?);
            }
            ("xipdata", FieldVal::Bytes(v)) => self.xipdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! IPv6 Fragment Header (`ipv6frag`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8200 §4.5. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IPv6 Fragment Header (`ipv6frag`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ipv6fragSpec {
    /// Next header protocol number (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Reserved octet (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// 13-bit fragment offset in 8-octet units (`offset`, range/enum: `0..8191`).
    pub offset: Option<u16>,
    /// 2-bit reserved field before M flag (`resbits`, range/enum: `0..3`).
    pub resbits: Option<u8>,
    /// M (More Fragments) bit (`morefrags`, range/enum: `bool`).
    pub morefrags: Option<bool>,
    /// 32-bit fragment identification (`fragid`, range/enum: `0..4294967295`).
    pub fragid: Option<u32>,
    /// Fragment payload bytes (`fragdata`, range/enum: `bytes`).
    pub fragdata: Option<Vec<u8>>,
}

impl<'a> Ipv6fragSpec {
    /// Applies a single parsed `ipv6frag` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("offset", FieldVal::U64(v)) => {
                self.offset = Some(u16::try_from(*v).map_err(|_| "offset out of range")?);
            }
            ("resbits", FieldVal::U64(v)) => {
                self.resbits = Some(u8::try_from(*v).map_err(|_| "resbits out of range")?);
            }
            ("morefrags", FieldVal::Bool(v)) => self.morefrags = Some(*v),
            ("morefrags", FieldVal::Flag) => self.morefrags = Some(true),
            ("fragid", FieldVal::U64(v)) => {
                self.fragid = Some(u32::try_from(*v).map_err(|_| "fragid out of range")?);
            }
            ("fragdata", FieldVal::Bytes(v)) => self.fragdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

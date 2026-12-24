//! IP Payload Compression Protocol (IPComp) (`ipcomp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3173. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IP Payload Compression Protocol (IPComp) (`ipcomp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpcompSpec {
    /// Inner Next Header protocol number (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// Reserved flags byte (0) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Compression Parameter Index (1=OUI, 2=DEFLATE, 3=LZS, 4=LZJH) (`cpi`, range/enum: `0..65535`).
    pub cpi: Option<u16>,
    /// Shorthand for CPI=2 (DEFLATE) (`deflate`, range/enum: `bool`).
    pub deflate: Option<bool>,
    /// Shorthand for CPI=3 (LZS) (`lzs`, range/enum: `bool`).
    pub lzs: Option<bool>,
    /// Shorthand for CPI=4 (LZJH) (`lzjh`, range/enum: `bool`).
    pub lzjh: Option<bool>,
    /// Shorthand for CPI=1 (OUI) (`oui`, range/enum: `bool`).
    pub oui: Option<bool>,
    /// Compressed payload bytes (`compdata`, range/enum: `hex`).
    pub compdata: Option<Vec<u8>>,
    /// Compressed payload length (`datalen`, range/enum: `0..1400`).
    pub datalen: Option<u16>,
    /// Emit raw opaque payload (`raw`, range/enum: `bool`).
    pub raw: Option<bool>,
}

impl<'a> IpcompSpec {
    /// Applies a single parsed `ipcomp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nexthdr", FieldVal::U64(v)) => {
                self.nexthdr = Some(u8::try_from(*v).map_err(|_| "nexthdr out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("cpi", FieldVal::U64(v)) => {
                self.cpi = Some(u16::try_from(*v).map_err(|_| "cpi out of range")?)
            }
            ("deflate", FieldVal::Bool(v)) => self.deflate = Some(*v),
            ("deflate", FieldVal::Flag) => self.deflate = Some(true),
            ("lzs", FieldVal::Bool(v)) => self.lzs = Some(*v),
            ("lzs", FieldVal::Flag) => self.lzs = Some(true),
            ("lzjh", FieldVal::Bool(v)) => self.lzjh = Some(*v),
            ("lzjh", FieldVal::Flag) => self.lzjh = Some(true),
            ("oui", FieldVal::Bool(v)) => self.oui = Some(*v),
            ("oui", FieldVal::Flag) => self.oui = Some(true),
            ("compdata", FieldVal::Bytes(v)) => self.compdata = Some(v.clone()),
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?)
            }
            ("raw", FieldVal::Bool(v)) => self.raw = Some(*v),
            ("raw", FieldVal::Flag) => self.raw = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

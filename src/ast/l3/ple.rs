//! Private Line Emulation / BIT-EMU (`ple`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 9801 (IANA 147 BIT-EMU). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Private Line Emulation / BIT-EMU (`ple`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PleSpec {
    /// First nibble (0000 for PLE control word) (`pfn`, range/enum: `0..15`).
    pub pfn: Option<u8>,
    /// Loss of Signal / attachment circuit fault flag (`lbit`, range/enum: `bool`).
    pub lbit: Option<bool>,
    /// Remote packet loss indicator flag (`rbit`, range/enum: `bool`).
    pub rbit: Option<bool>,
    /// Reserved bits (`rsv`, range/enum: `0..3`).
    pub rsv: Option<u8>,
    /// Fragmentation bits (`frg`, range/enum: `0..3`).
    pub frg: Option<u8>,
    /// Control word length field (`cwlen`, range/enum: `0..63`).
    pub cwlen: Option<u8>,
    /// Control word sequence number (`cwseq`, range/enum: `0..65535`).
    pub cwseq: Option<u16>,
    /// Transparent bit-stream emulation payload (`bitstream`, range/enum: `bytes`).
    pub bitstream: Option<Vec<u8>>,
}

impl<'a> PleSpec {
    /// Applies a single parsed `ple` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pfn", FieldVal::U64(v)) => {
                self.pfn = Some(u8::try_from(*v).map_err(|_| "pfn out of range")?);
            }
            ("lbit", FieldVal::Bool(v)) => self.lbit = Some(*v),
            ("lbit", FieldVal::Flag) => self.lbit = Some(true),
            ("rbit", FieldVal::Bool(v)) => self.rbit = Some(*v),
            ("rbit", FieldVal::Flag) => self.rbit = Some(true),
            ("rsv", FieldVal::U64(v)) => {
                self.rsv = Some(u8::try_from(*v).map_err(|_| "rsv out of range")?);
            }
            ("frg", FieldVal::U64(v)) => {
                self.frg = Some(u8::try_from(*v).map_err(|_| "frg out of range")?);
            }
            ("cwlen", FieldVal::U64(v)) => {
                self.cwlen = Some(u8::try_from(*v).map_err(|_| "cwlen out of range")?);
            }
            ("cwseq", FieldVal::U64(v)) => {
                self.cwseq = Some(u16::try_from(*v).map_err(|_| "cwseq out of range")?);
            }
            ("bitstream", FieldVal::Bytes(v)) => self.bitstream = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Distributed Checksum Clearinghouse Protocol (DCC) (`dcc`) Abstract Syntax Tree definitions.
//!
//! Standard: Rhyolite DCC Anti-Spam Protocol (IANA UDP 6277). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Distributed Checksum Clearinghouse Protocol (DCC) (`dcc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DccSpec<'a> {
    /// DCC packet total length (`dcclen`, range/enum: `44..65535`).
    pub dcclen: Option<u16>,
    /// DCC packet version (`dccver`, range/enum: `1..6`).
    pub dccver: Option<u16>,
    /// DCC operation (0=NOP, 1=REPORT, 2=QUERY, 3=QUERY_RESP, 4=ADMN, 5=OK) (`dccop`, range/enum: `0..25`).
    pub dccop: Option<u8>,
    /// Tag byte (`dcctag`, range/enum: `0..255`).
    pub dcctag: Option<u8>,
    /// DCC operation flags (`dccflags`, range/enum: `0..255`).
    pub dccflags: Option<u8>,
    /// DCC client identifier (`clientid`, range/enum: `0..4294967295`).
    pub clientid: Option<u32>,
    /// Request sequence number (`dccseq`, range/enum: `0..4294967295`).
    pub dccseq: Option<u32>,
    /// Body fuzzy checksum digest (`bodyck`, range/enum: `16-byte hex`).
    pub bodyck: Option<Vec<u8>>,
    /// Fuz1 fuzzy checksum digest (`fuz1ck`, range/enum: `16-byte hex`).
    pub fuz1ck: Option<Vec<u8>>,
    /// Fuz2 fuzzy checksum digest (`fuz2ck`, range/enum: `16-byte hex`).
    pub fuz2ck: Option<Vec<u8>>,
    /// Bulk target recipient count (`targetcnt`, range/enum: `0..4294967295`).
    pub targetcnt: Option<u32>,
    /// Server brand signature string (`brand`, range/enum: `utf8`).
    pub brand: Option<&'a str>,
}

impl<'a> DccSpec<'a> {
    /// Applies a single parsed `dcc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dcclen", FieldVal::U64(v)) => {
                self.dcclen = Some(u16::try_from(*v).map_err(|_| "dcclen out of range")?)
            }
            ("dccver", FieldVal::U64(v)) => {
                self.dccver = Some(u16::try_from(*v).map_err(|_| "dccver out of range")?)
            }
            ("dccop", FieldVal::U64(v)) => {
                self.dccop = Some(u8::try_from(*v).map_err(|_| "dccop out of range")?)
            }
            ("dcctag", FieldVal::U64(v)) => {
                self.dcctag = Some(u8::try_from(*v).map_err(|_| "dcctag out of range")?)
            }
            ("dccflags", FieldVal::U64(v)) => {
                self.dccflags = Some(u8::try_from(*v).map_err(|_| "dccflags out of range")?)
            }
            ("clientid", FieldVal::U64(v)) => {
                self.clientid = Some(u32::try_from(*v).map_err(|_| "clientid out of range")?)
            }
            ("dccseq", FieldVal::U64(v)) => {
                self.dccseq = Some(u32::try_from(*v).map_err(|_| "dccseq out of range")?)
            }
            ("bodyck", FieldVal::Bytes(v)) => self.bodyck = Some(v.clone()),
            ("fuz1ck", FieldVal::Bytes(v)) => self.fuz1ck = Some(v.clone()),
            ("fuz2ck", FieldVal::Bytes(v)) => self.fuz2ck = Some(v.clone()),
            ("targetcnt", FieldVal::U64(v)) => {
                self.targetcnt = Some(u32::try_from(*v).map_err(|_| "targetcnt out of range")?)
            }
            ("brand", FieldVal::Str(v)) => self.brand = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

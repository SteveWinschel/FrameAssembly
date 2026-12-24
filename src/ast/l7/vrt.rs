//! VITA 49 VITA Radio Transport (VRT) (`vrt`) Abstract Syntax Tree definitions.
//!
//! Standard: ANSI/VITA 49.0-2007 Radio Transport Standard (UDP 4991). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// VITA 49 VITA Radio Transport (VRT) (`vrt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VrtSpec {
    /// VRT packet type (1=IF Data w/ Stream ID) (`pkttype`, range/enum: `0..7`).
    pub pkttype: Option<u8>,
    /// Class ID present flag (`cidflag`, range/enum: `true|false`).
    pub cidflag: Option<bool>,
    /// Trailer present flag (`tflag`, range/enum: `true|false`).
    pub tflag: Option<bool>,
    /// Timestamp mode flag (`tsmflag`, range/enum: `true|false`).
    pub tsmflag: Option<bool>,
    /// Integer timestamp type (`tsi`, range/enum: `0..3`).
    pub tsi: Option<u8>,
    /// Fractional timestamp type (`tsf`, range/enum: `0..3`).
    pub tsf: Option<u8>,
    /// 4-bit packet counter (`pktcnt`, range/enum: `0..15`).
    pub pktcnt: Option<u8>,
    /// Packet size in 32-bit words (`wordlen`, range/enum: `1..65535`).
    pub wordlen: Option<u16>,
    /// 32-bit Stream Identifier (`streamid`, range/enum: `0..4294967295`).
    pub streamid: Option<u32>,
    /// Optional integer timestamp (`tsint`, range/enum: `0..4294967295`).
    pub tsint: Option<u32>,
    /// IF signal sample payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> VrtSpec {
    /// Applies a single parsed `vrt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("cidflag", FieldVal::Bool(v)) => self.cidflag = Some(*v),
            ("cidflag", FieldVal::Flag) => self.cidflag = Some(true),
            ("tflag", FieldVal::Bool(v)) => self.tflag = Some(*v),
            ("tflag", FieldVal::Flag) => self.tflag = Some(true),
            ("tsmflag", FieldVal::Bool(v)) => self.tsmflag = Some(*v),
            ("tsmflag", FieldVal::Flag) => self.tsmflag = Some(true),
            ("tsi", FieldVal::U64(v)) => {
                self.tsi = Some(u8::try_from(*v).map_err(|_| "tsi out of range")?);
            }
            ("tsf", FieldVal::U64(v)) => {
                self.tsf = Some(u8::try_from(*v).map_err(|_| "tsf out of range")?);
            }
            ("pktcnt", FieldVal::U64(v)) => {
                self.pktcnt = Some(u8::try_from(*v).map_err(|_| "pktcnt out of range")?);
            }
            ("wordlen", FieldVal::U64(v)) => {
                self.wordlen = Some(u16::try_from(*v).map_err(|_| "wordlen out of range")?);
            }
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u32::try_from(*v).map_err(|_| "streamid out of range")?);
            }
            ("tsint", FieldVal::U64(v)) => {
                self.tsint = Some(u32::try_from(*v).map_err(|_| "tsint out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

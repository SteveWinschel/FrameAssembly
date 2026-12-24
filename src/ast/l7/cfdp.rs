//! CCSDS File Delivery Protocol (`cfdp`) Abstract Syntax Tree definitions.
//!
//! Standard: CCSDS 727.0-B-5 File Delivery Protocol (CFDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// CCSDS File Delivery Protocol (`cfdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CfdpSpec {
    /// CFDP version (0/1) (`version`, range/enum: `0..7`).
    pub version: Option<u8>,
    /// 0=File Directive, 1=File Data (`pdutype`, range/enum: `0..1`).
    pub pdutype: Option<u8>,
    /// 0=toward receiver, 1=toward sender (`direction`, range/enum: `0..1`).
    pub direction: Option<u8>,
    /// 0=acknowledged, 1=unacknowledged (`transmode`, range/enum: `0..1`).
    pub transmode: Option<u8>,
    /// CRC trailer flag (`crcflag`, range/enum: `bool`).
    pub crcflag: Option<bool>,
    /// PDU data field length (`pdulen`, range/enum: `0..65535`).
    pub pdulen: Option<u16>,
    /// Source entity ID (`srcentity`, range/enum: `0..18446744073709551615`).
    pub srcentity: Option<u64>,
    /// Destination entity ID (`dstentity`, range/enum: `0..18446744073709551615`).
    pub dstentity: Option<u64>,
    /// Transaction sequence number (`txseq`, range/enum: `0..18446744073709551615`).
    pub txseq: Option<u64>,
    /// 4=EOF, 5=Finished, 6=ACK, 7=Metadata (`directive`, range/enum: `4..12`).
    pub directive: Option<u8>,
}

impl<'a> CfdpSpec {
    /// Applies a single parsed `cfdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("direction", FieldVal::U64(v)) => {
                self.direction = Some(u8::try_from(*v).map_err(|_| "direction out of range")?);
            }
            ("transmode", FieldVal::U64(v)) => {
                self.transmode = Some(u8::try_from(*v).map_err(|_| "transmode out of range")?);
            }
            ("crcflag", FieldVal::Bool(v)) => self.crcflag = Some(*v),
            ("crcflag", FieldVal::Flag) => self.crcflag = Some(true),
            ("pdulen", FieldVal::U64(v)) => {
                self.pdulen = Some(u16::try_from(*v).map_err(|_| "pdulen out of range")?);
            }
            ("srcentity", FieldVal::U64(v)) => self.srcentity = Some(*v),
            ("dstentity", FieldVal::U64(v)) => self.dstentity = Some(*v),
            ("txseq", FieldVal::U64(v)) => self.txseq = Some(*v),
            ("directive", FieldVal::U64(v)) => {
                self.directive = Some(u8::try_from(*v).map_err(|_| "directive out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

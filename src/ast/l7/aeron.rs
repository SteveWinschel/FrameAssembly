//! Aeron Reliable UDP Messaging Transport (`aeron`) Abstract Syntax Tree definitions.
//!
//! Standard: Real Logic Aeron Binary Wire Protocol (UDP 40123). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Aeron Reliable UDP Messaging Transport (`aeron`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AeronSpec {
    /// Frame length in bytes (LE) (`framelen`, range/enum: `0..65535`).
    pub framelen: Option<i32>,
    /// Aeron wire version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Fragment flags (0xC0=unfragmented) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// 0=PAD, 1=DATA, 2=NAK, 3=SM, 4=ERR, 5=SETUP, 6=RTTM (`hdrtype`, range/enum: `0..6`).
    pub hdrtype: Option<u16>,
    /// Term buffer offset (`termoffset`, range/enum: `0..2147483647`).
    pub termoffset: Option<i32>,
    /// Publication session ID (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Stream identifier (`streamid`, range/enum: `0..4294967295`).
    pub streamid: Option<u32>,
    /// Active term ID (`termid`, range/enum: `0..4294967295`).
    pub termid: Option<u32>,
    /// Reserved/correlation value (`reserved`, range/enum: `-9223372036854775808..9223372036854775807`).
    pub reserved: Option<i64>,
    /// Application data frame payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> AeronSpec {
    /// Applies a single parsed `aeron` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("framelen", FieldVal::I64(v)) => {
                self.framelen = Some(i32::try_from(*v).map_err(|_| "framelen out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("hdrtype", FieldVal::U64(v)) => {
                self.hdrtype = Some(u16::try_from(*v).map_err(|_| "hdrtype out of range")?);
            }
            ("termoffset", FieldVal::I64(v)) => {
                self.termoffset = Some(i32::try_from(*v).map_err(|_| "termoffset out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u32::try_from(*v).map_err(|_| "streamid out of range")?);
            }
            ("termid", FieldVal::U64(v)) => {
                self.termid = Some(u32::try_from(*v).map_err(|_| "termid out of range")?);
            }
            ("reserved", FieldVal::I64(v)) => self.reserved = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

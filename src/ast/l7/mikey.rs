//! Multimedia Internet KEYing (MIKEY) (`mikey`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3830. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Multimedia Internet KEYing (MIKEY) (`mikey`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MikeySpec<'a> {
    /// MIKEY version (1 per RFC 3830) (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// MIKEY message data type (0=Pre-shared) (`datatype`, range/enum: `psk|pskver|pubkey|pubkeyver|dhinit|dhresp|error|u8`).
    pub datatype: Option<&'a str>,
    /// Next payload type (0=Last payload) (`nextpayload`, range/enum: `0..=255`).
    pub nextpayload: Option<u8>,
    /// Response requested V bit (`vbit`, range/enum: `true|false`).
    pub vbit: Option<bool>,
    /// 7-bit PRF function (0=MIKEY-1) (`prffunc`, range/enum: `0..=127`).
    pub prffunc: Option<u8>,
    /// Crypto Session Bundle ID (`csbid`, range/enum: `0..=4294967295`).
    pub csbid: Option<u32>,
    /// Number of crypto sessions (`cscount`, range/enum: `0..=255`).
    pub cscount: Option<u8>,
    /// CS ID map type (0=SRTP-ID) (`csmaptype`, range/enum: `0..=255`).
    pub csmaptype: Option<u8>,
    /// Trailing MIKEY payload chain bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
    /// Helper SRTP-ID session count (`ssrccount`, range/enum: `0..=255`).
    pub ssrccount: Option<u8>,
}

impl<'a> MikeySpec<'a> {
    /// Applies a single parsed `mikey` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("datatype", FieldVal::Str(v)) => self.datatype = Some(*v),
            ("nextpayload", FieldVal::U64(v)) => {
                self.nextpayload = Some(u8::try_from(*v).map_err(|_| "nextpayload out of range")?)
            }
            ("vbit", FieldVal::Bool(v)) => self.vbit = Some(*v),
            ("vbit", FieldVal::Flag) => self.vbit = Some(true),
            ("prffunc", FieldVal::U64(v)) => {
                self.prffunc = Some(u8::try_from(*v).map_err(|_| "prffunc out of range")?)
            }
            ("csbid", FieldVal::U64(v)) => {
                self.csbid = Some(u32::try_from(*v).map_err(|_| "csbid out of range")?)
            }
            ("cscount", FieldVal::U64(v)) => {
                self.cscount = Some(u8::try_from(*v).map_err(|_| "cscount out of range")?)
            }
            ("csmaptype", FieldVal::U64(v)) => {
                self.csmaptype = Some(u8::try_from(*v).map_err(|_| "csmaptype out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("ssrccount", FieldVal::U64(v)) => {
                self.ssrccount = Some(u8::try_from(*v).map_err(|_| "ssrccount out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

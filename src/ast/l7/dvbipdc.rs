//! ETSI DVB-IPDC ESG Bootstrap (`dvbipdc`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI TS 102 471 (DVB-IPDC). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ETSI DVB-IPDC ESG Bootstrap (`dvbipdc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DvbipdcSpec {
    /// ALC version nibble (1 required by Wireshark dissector) (`alcver`, range/enum: `1..=1`).
    pub alcver: Option<u8>,
    /// 2-bit congestion control flag length (`cflag`, range/enum: `0..=3`).
    pub cflag: Option<u8>,
    /// Transport Session Identifier (TSI) half-word flag (`sflag`, range/enum: `true|false`).
    pub sflag: Option<bool>,
    /// 2-bit Transport Object Identifier (TOI) flag (`oflag`, range/enum: `0..=3`).
    pub oflag: Option<u8>,
    /// Half-word flag (`hflag`, range/enum: `true|false`).
    pub hflag: Option<bool>,
    /// Sender current time flag (`tflag`, range/enum: `true|false`).
    pub tflag: Option<bool>,
    /// Close session flag (`aflag`, range/enum: `true|false`).
    pub aflag: Option<bool>,
    /// Close object flag (`bflag`, range/enum: `true|false`).
    pub bflag: Option<bool>,
    /// ALC header extension length in 32-bit words (`hdrlen`, range/enum: `0..=255`).
    pub hdrlen: Option<u8>,
    /// ALC codepoint (payload encoding) (`codepoint`, range/enum: `0..=255`).
    pub codepoint: Option<u8>,
    /// ESG bootstrap ALC body bytes (`data`, range/enum: `0..=1400 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> DvbipdcSpec {
    /// Applies a single parsed `dvbipdc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("alcver", FieldVal::U64(v)) => {
                self.alcver = Some(u8::try_from(*v).map_err(|_| "alcver out of range")?)
            }
            ("cflag", FieldVal::U64(v)) => {
                self.cflag = Some(u8::try_from(*v).map_err(|_| "cflag out of range")?)
            }
            ("sflag", FieldVal::Bool(v)) => self.sflag = Some(*v),
            ("sflag", FieldVal::Flag) => self.sflag = Some(true),
            ("oflag", FieldVal::U64(v)) => {
                self.oflag = Some(u8::try_from(*v).map_err(|_| "oflag out of range")?)
            }
            ("hflag", FieldVal::Bool(v)) => self.hflag = Some(*v),
            ("hflag", FieldVal::Flag) => self.hflag = Some(true),
            ("tflag", FieldVal::Bool(v)) => self.tflag = Some(*v),
            ("tflag", FieldVal::Flag) => self.tflag = Some(true),
            ("aflag", FieldVal::Bool(v)) => self.aflag = Some(*v),
            ("aflag", FieldVal::Flag) => self.aflag = Some(true),
            ("bflag", FieldVal::Bool(v)) => self.bflag = Some(*v),
            ("bflag", FieldVal::Flag) => self.bflag = Some(true),
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("codepoint", FieldVal::U64(v)) => {
                self.codepoint = Some(u8::try_from(*v).map_err(|_| "codepoint out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

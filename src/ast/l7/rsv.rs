//! IEC 61850-90-5 Routable Sampled Values (R-SV) (`rsv`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 61850-90-5:2012 (<https://webstore.iec.ch/publication/6024>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// IEC 61850-90-5 Routable Sampled Values (R-SV) (`rsv`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RsvSpec<'a> {
    /// RFC 1240 Length Identifier (`li`, range/enum: `1..=1`).
    pub li: Option<u8>,
    /// RFC 1240 Transport Identifier (`ti`, range/enum: `0x40..=0x40`).
    pub ti: Option<u8>,
    /// Session Identifier (0xA2=R-SV, vs 0xA1=R-GOOSE) (`si`, range/enum: `0xA2..=0xA2`).
    pub si: Option<u8>,
    /// SPDU sequence number (`spduseq`, range/enum: `0..2^32-1`).
    pub spduseq: Option<u32>,
    /// Session version number (`vernum`, range/enum: `0..=65535`).
    pub vernum: Option<u16>,
    /// Time of current key (`timeofkey`, range/enum: `0..2^32-1`).
    pub timeofkey: Option<u32>,
    /// Time to next key (minutes) (`timetonext`, range/enum: `0..=65535`).
    pub timetonext: Option<u16>,
    /// Security algorithm flags (`secflags`, range/enum: `0..=65535`).
    pub secflags: Option<u16>,
    /// Security key ID (`keyid`, range/enum: `0..2^32-1`).
    pub keyid: Option<u32>,
    /// Sampled Values ID (`svid`, range/enum: `1..65 bytes`).
    pub svid: Option<&'a str>,
    /// Sample counter (`smpcnt`, range/enum: `0..=65535`).
    pub smpcnt: Option<u16>,
    /// Configuration revision (`confrev`, range/enum: `0..2^32-1`).
    pub confrev: Option<u32>,
    /// Synchronization status (`smpsynch`, range/enum: `0..=2`).
    pub smpsynch: Option<u8>,
}

impl<'a> RsvSpec<'a> {
    /// Applies a single parsed `rsv` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("li", FieldVal::U64(v)) => {
                self.li = Some(u8::try_from(*v).map_err(|_| "li out of range")?);
            }
            ("ti", FieldVal::U64(v)) => {
                self.ti = Some(u8::try_from(*v).map_err(|_| "ti out of range")?);
            }
            ("si", FieldVal::U64(v)) => {
                self.si = Some(u8::try_from(*v).map_err(|_| "si out of range")?);
            }
            ("spduseq", FieldVal::U64(v)) => {
                self.spduseq = Some(u32::try_from(*v).map_err(|_| "spduseq out of range")?);
            }
            ("vernum", FieldVal::U64(v)) => {
                self.vernum = Some(u16::try_from(*v).map_err(|_| "vernum out of range")?);
            }
            ("timeofkey", FieldVal::U64(v)) => {
                self.timeofkey = Some(u32::try_from(*v).map_err(|_| "timeofkey out of range")?);
            }
            ("timetonext", FieldVal::U64(v)) => {
                self.timetonext = Some(u16::try_from(*v).map_err(|_| "timetonext out of range")?);
            }
            ("secflags", FieldVal::U64(v)) => {
                self.secflags = Some(u16::try_from(*v).map_err(|_| "secflags out of range")?);
            }
            ("keyid", FieldVal::U64(v)) => {
                self.keyid = Some(u32::try_from(*v).map_err(|_| "keyid out of range")?);
            }
            ("svid", FieldVal::Str(v)) => self.svid = Some(*v),
            ("smpcnt", FieldVal::U64(v)) => {
                self.smpcnt = Some(u16::try_from(*v).map_err(|_| "smpcnt out of range")?);
            }
            ("confrev", FieldVal::U64(v)) => {
                self.confrev = Some(u32::try_from(*v).map_err(|_| "confrev out of range")?);
            }
            ("smpsynch", FieldVal::U64(v)) => {
                self.smpsynch = Some(u8::try_from(*v).map_err(|_| "smpsynch out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

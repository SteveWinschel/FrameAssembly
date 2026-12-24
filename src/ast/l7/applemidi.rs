//! Apple Network-MIDI Session Protocol (RTP-MIDI) (`applemidi`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6295 / Apple Network MIDI. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Apple Network-MIDI Session Protocol (RTP-MIDI) (`applemidi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplemidiSpec<'a> {
    /// 2-char AppleMIDI command (IN, OK, NO, BY, CK, RS) (`cmd`, range/enum: `in|ok|no|by|ck|rs`).
    pub cmd: Option<&'a str>,
    /// Protocol version (default 2) (`version`, range/enum: `1..=255`).
    pub version: Option<u32>,
    /// 32-bit initiator token (0x12345678) (`token`, range/enum: `0..=4294967295`).
    pub token: Option<u32>,
    /// Sender SSRC identifier (0xAABBCCDD) (`ssrc`, range/enum: `0..=4294967295`).
    pub ssrc: Option<u32>,
    /// Null-terminated session endpoint name (`name`, range/enum: `0..=63 UTF-8`).
    pub name: Option<&'a str>,
    /// CK synchronization timestamp count (`count`, range/enum: `0..=2`).
    pub count: Option<u8>,
    /// CK Timestamp 1 (100us ticks) (`ts1`, range/enum: `0..=u64::MAX`).
    pub ts1: Option<u64>,
    /// CK Timestamp 2 (`ts2`, range/enum: `0..=u64::MAX`).
    pub ts2: Option<u64>,
    /// CK Timestamp 3 (`ts3`, range/enum: `0..=u64::MAX`).
    pub ts3: Option<u64>,
    /// RS receiver feedback sequence number (`rseqno`, range/enum: `0..=4294967295`).
    pub rseqno: Option<u32>,
}

impl<'a> ApplemidiSpec<'a> {
    /// Applies a single parsed `applemidi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("token", FieldVal::U64(v)) => {
                self.token = Some(u32::try_from(*v).map_err(|_| "token out of range")?)
            }
            ("ssrc", FieldVal::U64(v)) => {
                self.ssrc = Some(u32::try_from(*v).map_err(|_| "ssrc out of range")?)
            }
            ("name", FieldVal::Str(v)) => self.name = Some(*v),
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u8::try_from(*v).map_err(|_| "count out of range")?)
            }
            ("ts1", FieldVal::U64(v)) => self.ts1 = Some(*v),
            ("ts2", FieldVal::U64(v)) => self.ts2 = Some(*v),
            ("ts3", FieldVal::U64(v)) => self.ts3 = Some(*v),
            ("rseqno", FieldVal::U64(v)) => {
                self.rseqno = Some(u32::try_from(*v).map_err(|_| "rseqno out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

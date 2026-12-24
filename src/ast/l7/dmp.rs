//! Direct Message Profile (STANAG 4406 Annex E) (`dmp`) Abstract Syntax Tree definitions.
//!
//! Standard: NATO STANAG 4406 Annex E (DMP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Direct Message Profile (STANAG 4406 Annex E) (`dmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DmpSpec<'a> {
    /// DMP version (wire 0=v1, 1=v2) (`version`, range/enum: `1..=2`).
    pub version: Option<u8>,
    /// 3-bit hop count (`hopcount`, range/enum: `0..=7`).
    pub hopcount: Option<u8>,
    /// Address encoding mode (`addrencoding`, range/enum: `direct|extended`).
    pub addrencoding: Option<&'a str>,
    /// Include trailing CRC-16 checksum flag (`usechecksum`, range/enum: `true|false`).
    pub usechecksum: Option<bool>,
    /// 3-bit DMP content type (`contenttype`, range/enum: `message|report|notif|ack|u8`).
    pub contenttype: Option<&'a str>,
    /// Message identifier (`msgid`, range/enum: `0..=65535`).
    pub msgid: Option<u16>,
    /// Submission time value (`subtime`, range/enum: `0..=65535`).
    pub subtime: Option<u16>,
    /// 2-bit message type (`msgtype`, range/enum: `operation|project|exercise|drill`).
    pub msgtype: Option<&'a str>,
    /// 3-bit military precedence (`precedence`, range/enum: `deferred|routine|priority|immediate|flash|override`).
    pub precedence: Option<&'a str>,
    /// 3-bit security classification (`secclass`, range/enum: `0..=7`).
    pub secclass: Option<u8>,
    /// 3-bit security policy (`secpolicy`, range/enum: `0..=7`).
    pub secpolicy: Option<u8>,
    /// User data message body bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> DmpSpec<'a> {
    /// Applies a single parsed `dmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("hopcount", FieldVal::U64(v)) => {
                self.hopcount = Some(u8::try_from(*v).map_err(|_| "hopcount out of range")?)
            }
            ("addrencoding", FieldVal::Str(v)) => self.addrencoding = Some(*v),
            ("usechecksum", FieldVal::Bool(v)) => self.usechecksum = Some(*v),
            ("usechecksum", FieldVal::Flag) => self.usechecksum = Some(true),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("subtime", FieldVal::U64(v)) => {
                self.subtime = Some(u16::try_from(*v).map_err(|_| "subtime out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("precedence", FieldVal::Str(v)) => self.precedence = Some(*v),
            ("secclass", FieldVal::U64(v)) => {
                self.secclass = Some(u8::try_from(*v).map_err(|_| "secclass out of range")?)
            }
            ("secpolicy", FieldVal::U64(v)) => {
                self.secpolicy = Some(u8::try_from(*v).map_err(|_| "secpolicy out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

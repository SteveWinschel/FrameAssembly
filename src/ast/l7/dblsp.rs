//! Dropbox LAN Sync Protocol (`dblsp`) Abstract Syntax Tree definitions.
//!
//! Standard: Dropbox LAN Sync Protocol v1 (TCP 17500). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Dropbox LAN Sync Protocol (`dblsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DblspSpec {
    /// Record type byte (22=Configuration, 20=ChangeCipherSpec, 23=ApplicationData) (`msgtype`, range/enum: `0..=255`).
    pub msgtype: Option<u8>,
    /// Protocol magic/version word (default 0x0300) (`magic`, range/enum: `0x0000..=0xFFFF`).
    pub magic: Option<u16>,
    /// Record body length (auto-computed if omitted) (`reclen`, range/enum: `0..=65535`).
    pub reclen: Option<u16>,
    /// Major version byte (high byte of magic) (`major`, range/enum: `0..=255`).
    pub major: Option<u8>,
    /// Minor version byte (low byte of magic) (`minor`, range/enum: `0..=255`).
    pub minor: Option<u8>,
    /// Mark record as Configuration/Handshake (type 22) (`handshake`, range/enum: `true|false`).
    pub handshake: Option<bool>,
    /// Mark record as ApplicationData (type 23) (`appdata`, range/enum: `true|false`).
    pub appdata: Option<bool>,
    /// Mark record as Alert (type 21) (`alert`, range/enum: `true|false`).
    pub alert: Option<bool>,
    /// Mark record as ChangeCipherSpec (type 20) (`ccs`, range/enum: `true|false`).
    pub ccs: Option<bool>,
    /// Raw record payload bytes (`bodyhex`, range/enum: `0..4096 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> DblspSpec {
    /// Applies a single parsed `dblsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("reclen", FieldVal::U64(v)) => {
                self.reclen = Some(u16::try_from(*v).map_err(|_| "reclen out of range")?)
            }
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u8::try_from(*v).map_err(|_| "major out of range")?)
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u8::try_from(*v).map_err(|_| "minor out of range")?)
            }
            ("handshake", FieldVal::Bool(v)) => self.handshake = Some(*v),
            ("handshake", FieldVal::Flag) => self.handshake = Some(true),
            ("appdata", FieldVal::Bool(v)) => self.appdata = Some(*v),
            ("appdata", FieldVal::Flag) => self.appdata = Some(true),
            ("alert", FieldVal::Bool(v)) => self.alert = Some(*v),
            ("alert", FieldVal::Flag) => self.alert = Some(true),
            ("ccs", FieldVal::Bool(v)) => self.ccs = Some(*v),
            ("ccs", FieldVal::Flag) => self.ccs = Some(true),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

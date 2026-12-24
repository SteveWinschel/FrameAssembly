//! Cisco Wireless IDS Capture Protocol (`cwids`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco WLC Wireless IDS Frame Capture (UDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Cisco Wireless IDS Capture Protocol (`cwids`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CwidsSpec {
    /// Capture header version (`version`, range/enum: `0..65535`).
    pub version: Option<u16>,
    /// 48-bit microsecond timestamp (`timestamp`, range/enum: `0..281474976710655`).
    pub timestamp: Option<u64>,
    /// 802.11 RF channel (`channel`, range/enum: `1..196`).
    pub channel: Option<u8>,
    /// Original 802.11 frame length (`origlen`, range/enum: `10..2346`).
    pub origlen: Option<u16>,
    /// Captured 802.11 frame length (`caplen`, range/enum: `10..2346`).
    pub caplen: Option<u16>,
    /// Encapsulated IEEE 802.11 frame (`wlanframe`, range/enum: `10..1400B`).
    pub wlanframe: Option<Vec<u8>>,
}

impl<'a> CwidsSpec {
    /// Applies a single parsed `cwids` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("origlen", FieldVal::U64(v)) => {
                self.origlen = Some(u16::try_from(*v).map_err(|_| "origlen out of range")?);
            }
            ("caplen", FieldVal::U64(v)) => {
                self.caplen = Some(u16::try_from(*v).map_err(|_| "caplen out of range")?);
            }
            ("wlanframe", FieldVal::Bytes(v)) => self.wlanframe = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

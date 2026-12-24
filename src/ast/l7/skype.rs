//! Legacy Skype Protocol (`skype`) Abstract Syntax Tree definitions.
//!
//! Standard: Legacy Skype wire format (Wireshark packet-skype.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Legacy Skype Protocol (`skype`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SkypeSpec {
    /// Start-of-message identifier (`somid`, range/enum: `0..65535`).
    pub somid: Option<u16>,
    /// Message type (`somtype`, range/enum: `0..255`).
    pub somtype: Option<u8>,
    /// Obfuscation IV (`iv`, range/enum: `0..4294967295`).
    pub iv: Option<u32>,
    /// Payload CRC (`crc`, range/enum: `0..4294967295`).
    pub crc: Option<u32>,
    /// Encrypted Skype frame bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SkypeSpec {
    /// Applies a single parsed `skype` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("somid", FieldVal::U64(v)) => {
                self.somid = Some(u16::try_from(*v).map_err(|_| "somid out of range")?);
            }
            ("somtype", FieldVal::U64(v)) => {
                self.somtype = Some(u8::try_from(*v).map_err(|_| "somtype out of range")?);
            }
            ("iv", FieldVal::U64(v)) => {
                self.iv = Some(u32::try_from(*v).map_err(|_| "iv out of range")?);
            }
            ("crc", FieldVal::U64(v)) => {
                self.crc = Some(u32::try_from(*v).map_err(|_| "crc out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Smart Message Language (SML) (`sml`) Abstract Syntax Tree definitions.
//!
//! Standard: BSI TR-03109 / DIN EN 62056 Smart Message Language (SML v1.04). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Smart Message Language (SML) (`sml`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SmlSpec<'a> {
    /// SML escape sequence (`esc`, range/enum: `0x1b1b1b1b`).
    pub esc: Option<u32>,
    /// SML transport version 1 (`version`, range/enum: `0x01010101`).
    pub version: Option<u32>,
    /// Optional transaction ID (`txid`, range/enum: `bytes`).
    pub txid: Option<&'a str>,
    /// Optional group number (`groupno`, range/enum: `0..255`).
    pub groupno: Option<u8>,
    /// Trailing CRC-16 (`crc`, range/enum: `0..65535`).
    pub crc: Option<u16>,
    /// SML message body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SmlSpec<'a> {
    /// Applies a single parsed `sml` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("esc", FieldVal::U64(v)) => {
                self.esc = Some(u32::try_from(*v).map_err(|_| "esc out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("txid", FieldVal::Str(v)) => self.txid = Some(*v),
            ("groupno", FieldVal::U64(v)) => {
                self.groupno = Some(u8::try_from(*v).map_err(|_| "groupno out of range")?);
            }
            ("crc", FieldVal::U64(v)) => {
                self.crc = Some(u16::try_from(*v).map_err(|_| "crc out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

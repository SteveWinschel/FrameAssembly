//! Xyplex Terminal Server Protocol (`xyplex`) Abstract Syntax Tree definitions.
//!
//! Standard: Xyplex UDP 173 (Wireshark packet-xyplex.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Xyplex Terminal Server Protocol (`xyplex`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XyplexSpec {
    /// Xyplex message type (`type`, range/enum: `0..255`).
    pub r#type: Option<u8>,
    /// Padding byte (`pad`, range/enum: `0..255`).
    pub pad: Option<u8>,
    /// Target server port (`serverport`, range/enum: `0..65535`).
    pub serverport: Option<u16>,
    /// Return port (`returnport`, range/enum: `0..65535`).
    pub returnport: Option<u16>,
    /// Reserved field (`reserved`, range/enum: `0..65535`).
    pub reserved: Option<u16>,
    /// Reply code (`reply`, range/enum: `0..65535`).
    pub reply: Option<u16>,
    /// Xyplex request/reply payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> XyplexSpec {
    /// Applies a single parsed `xyplex` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("type", FieldVal::U64(v)) => {
                self.r#type = Some(u8::try_from(*v).map_err(|_| "type out of range")?);
            }
            ("pad", FieldVal::U64(v)) => {
                self.pad = Some(u8::try_from(*v).map_err(|_| "pad out of range")?);
            }
            ("serverport", FieldVal::U64(v)) => {
                self.serverport = Some(u16::try_from(*v).map_err(|_| "serverport out of range")?);
            }
            ("returnport", FieldVal::U64(v)) => {
                self.returnport = Some(u16::try_from(*v).map_err(|_| "returnport out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u16::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("reply", FieldVal::U64(v)) => {
                self.reply = Some(u16::try_from(*v).map_err(|_| "reply out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

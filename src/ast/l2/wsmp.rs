//! WAVE Short Message Protocol (IEEE 1609.3 WSMP) (`wsmp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE Std 1609.3-2016. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// WAVE Short Message Protocol (IEEE 1609.3 WSMP) (`wsmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WsmpSpec {
    /// WSMP version (2=1609.3-2010, 3=1609.3-2016) (`version`, range/enum: `2..3`).
    pub version: Option<u8>,
    /// v3 N-Header subtype (`subtype`, range/enum: `0..15`).
    pub subtype: Option<u8>,
    /// v3 N-Header Option Indicator (`optind`, range/enum: `bool`).
    pub optind: Option<bool>,
    /// v3 TPID (0 = PSID + len + data) (`tpid`, range/enum: `0..255`).
    pub tpid: Option<u8>,
    /// Provider Service Identifier (0x20 = BSM) (`psid`, range/enum: `0..4294967295`).
    pub psid: Option<u32>,
    /// v2 Element ID (0x80 = WSM) (`elemid`, range/enum: `0..255`).
    pub elemid: Option<u8>,
    /// Optional v2/v3 Channel Number extension (`channel`, range/enum: `0..255`).
    pub channel: Option<u8>,
    /// Optional Data Rate extension (`datarate`, range/enum: `0..255`).
    pub datarate: Option<u8>,
    /// Optional Transmit Power Used extension (`txpower`, range/enum: `-128..127`).
    pub txpower: Option<i8>,
    /// WSM payload length (`wsmlen`, range/enum: `0..65535`).
    pub wsmlen: Option<u16>,
    /// WSM payload bytes (`wsmdata`, range/enum: `hex`).
    pub wsmdata: Option<Vec<u8>>,
}

impl<'a> WsmpSpec {
    /// Applies a single parsed `wsmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?)
            }
            ("optind", FieldVal::Bool(v)) => self.optind = Some(*v),
            ("optind", FieldVal::Flag) => self.optind = Some(true),
            ("tpid", FieldVal::U64(v)) => {
                self.tpid = Some(u8::try_from(*v).map_err(|_| "tpid out of range")?)
            }
            ("psid", FieldVal::U64(v)) => {
                self.psid = Some(u32::try_from(*v).map_err(|_| "psid out of range")?)
            }
            ("elemid", FieldVal::U64(v)) => {
                self.elemid = Some(u8::try_from(*v).map_err(|_| "elemid out of range")?)
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?)
            }
            ("datarate", FieldVal::U64(v)) => {
                self.datarate = Some(u8::try_from(*v).map_err(|_| "datarate out of range")?)
            }
            ("txpower", FieldVal::I64(v)) => {
                self.txpower = Some(i8::try_from(*v).map_err(|_| "txpower out of range")?)
            }
            ("wsmlen", FieldVal::U64(v)) => {
                self.wsmlen = Some(u16::try_from(*v).map_err(|_| "wsmlen out of range")?)
            }
            ("wsmdata", FieldVal::Bytes(v)) => self.wsmdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

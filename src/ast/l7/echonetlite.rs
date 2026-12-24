//! ECHONET Lite Smart Home/Energy (`echonetlite`) Abstract Syntax Tree definitions.
//!
//! Standard: ECHONET Lite Specification v1.14 (<https://echonet.jp/spec_v114_lite_en/>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ECHONET Lite Smart Home/Energy (`echonetlite`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EchonetliteSpec {
    /// ECHONET Lite Header 1 (`ehd1`, range/enum: `0x10..=0x10`).
    pub ehd1: Option<u8>,
    /// Format identifier (0x81=Format 1) (`ehd2`, range/enum: `0x81|0x82`).
    pub ehd2: Option<u8>,
    /// Transaction ID (`tid`, range/enum: `0..=65535`).
    pub tid: Option<u16>,
    /// Source ECHONET Object (`seoj`, range/enum: `3 bytes`).
    pub seoj: Option<Vec<u8>>,
    /// Destination ECHONET Object (`deoj`, range/enum: `3 bytes`).
    pub deoj: Option<Vec<u8>>,
    /// Service code (0x62=Get, 0x72=Get_Res, 0x61=SetC) (`esv`, range/enum: `0x50..=0x7E`).
    pub esv: Option<u8>,
    /// Operation property count (`opc`, range/enum: `0..=255`).
    pub opc: Option<u8>,
    /// Property code (0x80=Operation Status) (`epc`, range/enum: `0x80..=0xFF`).
    pub epc: Option<u8>,
    /// Property data byte count (`pdc`, range/enum: `0..=255`).
    pub pdc: Option<u8>,
    /// Property value data (`edt`, range/enum: `0..255 bytes`).
    pub edt: Option<Vec<u8>>,
}

impl<'a> EchonetliteSpec {
    /// Applies a single parsed `echonetlite` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ehd1", FieldVal::U64(v)) => {
                self.ehd1 = Some(u8::try_from(*v).map_err(|_| "ehd1 out of range")?);
            }
            ("ehd2", FieldVal::U64(v)) => {
                self.ehd2 = Some(u8::try_from(*v).map_err(|_| "ehd2 out of range")?);
            }
            ("tid", FieldVal::U64(v)) => {
                self.tid = Some(u16::try_from(*v).map_err(|_| "tid out of range")?);
            }
            ("seoj", FieldVal::Bytes(v)) => self.seoj = Some(v.clone()),
            ("deoj", FieldVal::Bytes(v)) => self.deoj = Some(v.clone()),
            ("esv", FieldVal::U64(v)) => {
                self.esv = Some(u8::try_from(*v).map_err(|_| "esv out of range")?);
            }
            ("opc", FieldVal::U64(v)) => {
                self.opc = Some(u8::try_from(*v).map_err(|_| "opc out of range")?);
            }
            ("epc", FieldVal::U64(v)) => {
                self.epc = Some(u8::try_from(*v).map_err(|_| "epc out of range")?);
            }
            ("pdc", FieldVal::U64(v)) => {
                self.pdc = Some(u8::try_from(*v).map_err(|_| "pdc out of range")?);
            }
            ("edt", FieldVal::Bytes(v)) => self.edt = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

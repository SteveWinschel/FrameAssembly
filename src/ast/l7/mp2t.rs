//! MPEG-2 Transport Stream (ISO/IEC 13818-1) (`mp2t`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO/IEC 13818-1 (MPEG-TS). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MPEG-2 Transport Stream (ISO/IEC 13818-1) (`mp2t`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mp2tSpec {
    /// MPEG-TS sync byte (default 0x47) (`syncbyte`, range/enum: `0..=255`).
    pub syncbyte: Option<u8>,
    /// Transport Error Indicator bit (`tei`, range/enum: `true|false`).
    pub tei: Option<bool>,
    /// Payload Unit Start Indicator bit (`pusi`, range/enum: `true|false`).
    pub pusi: Option<bool>,
    /// Transport Priority bit (`prio`, range/enum: `true|false`).
    pub prio: Option<bool>,
    /// 13-bit Packet Identifier (default 0x1FFF Null Packet) (`pid`, range/enum: `0..=8191`).
    pub pid: Option<u16>,
    /// 2-bit Transport Scrambling Control (`scrambling`, range/enum: `0..=3`).
    pub scrambling: Option<u8>,
    /// 2-bit Adaptation Field Control (1=payload only) (`afc`, range/enum: `1..=3`).
    pub afc: Option<u8>,
    /// 4-bit Continuity Counter (`cc`, range/enum: `0..=15`).
    pub cc: Option<u8>,
    /// Default stuffing byte for 184B payload (`fillbyte`, range/enum: `0..=255`).
    pub fillbyte: Option<u8>,
    /// Custom TS packet payload bytes (`data`, range/enum: `0..=184 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> Mp2tSpec {
    /// Applies a single parsed `mp2t` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("syncbyte", FieldVal::U64(v)) => {
                self.syncbyte = Some(u8::try_from(*v).map_err(|_| "syncbyte out of range")?)
            }
            ("tei", FieldVal::Bool(v)) => self.tei = Some(*v),
            ("tei", FieldVal::Flag) => self.tei = Some(true),
            ("pusi", FieldVal::Bool(v)) => self.pusi = Some(*v),
            ("pusi", FieldVal::Flag) => self.pusi = Some(true),
            ("prio", FieldVal::Bool(v)) => self.prio = Some(*v),
            ("prio", FieldVal::Flag) => self.prio = Some(true),
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u16::try_from(*v).map_err(|_| "pid out of range")?)
            }
            ("scrambling", FieldVal::U64(v)) => {
                self.scrambling = Some(u8::try_from(*v).map_err(|_| "scrambling out of range")?)
            }
            ("afc", FieldVal::U64(v)) => {
                self.afc = Some(u8::try_from(*v).map_err(|_| "afc out of range")?)
            }
            ("cc", FieldVal::U64(v)) => {
                self.cc = Some(u8::try_from(*v).map_err(|_| "cc out of range")?)
            }
            ("fillbyte", FieldVal::U64(v)) => {
                self.fillbyte = Some(u8::try_from(*v).map_err(|_| "fillbyte out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Osmocom Osmux AMR Multiplexing (`osmux`) Abstract Syntax Tree definitions.
//!
//! Standard: Osmocom libosmo-netif Osmux Wire Format (UDP 1984). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Osmocom Osmux AMR Multiplexing (`osmux`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsmuxSpec {
    /// RTP Marker bit (`rtpm`, range/enum: `true|false`).
    pub rtpm: Option<bool>,
    /// Osmux Frame Type (0=SIGNAL, 1=VOICE_AMR, 2=DUMMY) (`ft`, range/enum: `0..2`).
    pub ft: Option<u8>,
    /// Number of batched AMR frames minus 1 (`ctr`, range/enum: `0..7`).
    pub ctr: Option<u8>,
    /// AMR F bit (`amrf`, range/enum: `true|false`).
    pub amrf: Option<bool>,
    /// AMR quality indicator (`amrq`, range/enum: `true|false`).
    pub amrq: Option<bool>,
    /// Sequence number (`seqnum`, range/enum: `0..255`).
    pub seqnum: Option<u8>,
    /// Circuit ID (`cid`, range/enum: `0..255`).
    pub cid: Option<u8>,
    /// AMR Codec Mode Request (`amrcmr`, range/enum: `0..15`).
    pub amrcmr: Option<u8>,
    /// AMR Frame Type (`amrft`, range/enum: `0..15`).
    pub amrft: Option<u8>,
    /// Batched AMR/dummy payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> OsmuxSpec {
    /// Applies a single parsed `osmux` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rtpm", FieldVal::Bool(v)) => self.rtpm = Some(*v),
            ("rtpm", FieldVal::Flag) => self.rtpm = Some(true),
            ("ft", FieldVal::U64(v)) => {
                self.ft = Some(u8::try_from(*v).map_err(|_| "ft out of range")?);
            }
            ("ctr", FieldVal::U64(v)) => {
                self.ctr = Some(u8::try_from(*v).map_err(|_| "ctr out of range")?);
            }
            ("amrf", FieldVal::Bool(v)) => self.amrf = Some(*v),
            ("amrf", FieldVal::Flag) => self.amrf = Some(true),
            ("amrq", FieldVal::Bool(v)) => self.amrq = Some(*v),
            ("amrq", FieldVal::Flag) => self.amrq = Some(true),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u8::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("cid", FieldVal::U64(v)) => {
                self.cid = Some(u8::try_from(*v).map_err(|_| "cid out of range")?);
            }
            ("amrcmr", FieldVal::U64(v)) => {
                self.amrcmr = Some(u8::try_from(*v).map_err(|_| "amrcmr out of range")?);
            }
            ("amrft", FieldVal::U64(v)) => {
                self.amrft = Some(u8::try_from(*v).map_err(|_| "amrft out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

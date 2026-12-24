//! Quake III Arena Network Protocol (`quake3`) Abstract Syntax Tree definitions.
//!
//! Standard: id Tech 3 / Quake III Arena Protocol (UDP 27960, master 27950). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Quake III Arena Network Protocol (`quake3`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Quake3Spec<'a> {
    /// Prefix 0xffffffff connectionless header (default) (`connectionless`, range/enum: `bool`).
    pub connectionless: bool,
    /// Connectionless command (getstatus, getinfo, getchallenge, connect, rcon, statusResponse, infoResponse) (`cmdtext`, range/enum: `utf8`).
    pub cmdtext: Option<&'a str>,
    /// Legacy Quake 3 marker byte before command (`q3marker`, range/enum: `0x00|0x02`).
    pub q3marker: Option<u8>,
    /// Game packet sequence number (`qseq`, range/enum: `0..2147483647`).
    pub qseq: Option<u32>,
    /// Set reliable bit on sequence (`qrel`, range/enum: `bool`).
    pub qrel: bool,
    /// Game packet ack sequence number (`qack`, range/enum: `0..2147483647`).
    pub qack: Option<u32>,
    /// Set reliable bit on ack (`qackrel`, range/enum: `bool`).
    pub qackrel: bool,
    /// Client qport identifier (`qport`, range/enum: `0..65535`).
    pub qport: Option<u16>,
    /// Optional \key\val infostring (`userinfo`, range/enum: `utf8`).
    pub userinfo: Option<&'a str>,
    /// Additional game/snapshot payload bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> Quake3Spec<'a> {
    /// Applies a single parsed `quake3` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("connectionless", FieldVal::Flag) => self.connectionless = true,
            ("cmdtext", FieldVal::Str(v)) => self.cmdtext = Some(*v),
            ("q3marker", FieldVal::U64(v)) => {
                self.q3marker = Some(u8::try_from(*v).map_err(|_| "q3marker out of range")?)
            }
            ("qseq", FieldVal::U64(v)) => {
                self.qseq = Some(u32::try_from(*v).map_err(|_| "qseq out of range")?)
            }
            ("qrel", FieldVal::Flag) => self.qrel = true,
            ("qack", FieldVal::U64(v)) => {
                self.qack = Some(u32::try_from(*v).map_err(|_| "qack out of range")?)
            }
            ("qackrel", FieldVal::Flag) => self.qackrel = true,
            ("qport", FieldVal::U64(v)) => {
                self.qport = Some(u16::try_from(*v).map_err(|_| "qport out of range")?)
            }
            ("userinfo", FieldVal::Str(v)) => self.userinfo = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

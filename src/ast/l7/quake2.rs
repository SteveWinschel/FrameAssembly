//! Quake II Network Protocol (`quake2`) Abstract Syntax Tree definitions.
//!
//! Standard: id Software Quake II Protocol (UDP 27910). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Quake II Network Protocol (`quake2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Quake2Spec<'a> {
    /// Prefix 0xffffffff connectionless header (default) (`connectionless`, range/enum: `bool`).
    pub connectionless: bool,
    /// Connectionless command text (status, info, getchallenge, connect, ping, rcon) (`cmdtext`, range/enum: `utf8`).
    pub cmdtext: Option<&'a str>,
    /// Game packet sequence number (when connected) (`qseq`, range/enum: `0..2147483647`).
    pub qseq: Option<u32>,
    /// Set reliable bit on sequence (`qrel`, range/enum: `bool`).
    pub qrel: bool,
    /// Game packet ack sequence number (`qack`, range/enum: `0..2147483647`).
    pub qack: Option<u32>,
    /// Set reliable bit on ack (`qackrel`, range/enum: `bool`).
    pub qackrel: bool,
    /// Client qport identifier (`qport`, range/enum: `0..65535`).
    pub qport: Option<u16>,
    /// Optional userinfo key/value string (`userinfo`, range/enum: `utf8`).
    pub userinfo: Option<&'a str>,
    /// Connection challenge integer (`challenge`, range/enum: `0..4294967295`).
    pub challenge: Option<u32>,
    /// Additional game payload bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> Quake2Spec<'a> {
    /// Applies a single parsed `quake2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("connectionless", FieldVal::Flag) => self.connectionless = true,
            ("cmdtext", FieldVal::Str(v)) => self.cmdtext = Some(*v),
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
            ("challenge", FieldVal::U64(v)) => {
                self.challenge = Some(u32::try_from(*v).map_err(|_| "challenge out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

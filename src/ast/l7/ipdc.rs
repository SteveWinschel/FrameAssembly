//! IP Device Control (SS7 over IP) (`ipdc`) Abstract Syntax Tree definitions.
//!
//! Standard: Bellcore/Telcordia IPDC. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IP Device Control (SS7 over IP) (`ipdc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpdcSpec {
    /// Receive sequence number N(r) (`recvseq`, range/enum: `0..255`).
    pub recvseq: Option<u8>,
    /// Send sequence number N(s) (`sendseq`, range/enum: `0..255`).
    pub sendseq: Option<u8>,
    /// IPDC transaction identifier (`transid`, range/enum: `0..4294967295`).
    pub transid: Option<u32>,
    /// IPDC message code (`msgcode`, range/enum: `0..65535`).
    pub msgcode: Option<u16>,
    /// Protocol identifier octet (`protid`, range/enum: `0..255`).
    pub protid: Option<u8>,
    /// IPDC version octet (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Optional IPDC TLV tags (`tags`, range/enum: `hex bytes`).
    pub tags: Option<Vec<u8>>,
    /// Shorthand for IPDC heartbeat/control frame (`keepalive`, range/enum: `bool`).
    pub keepalive: bool,
    /// Shorthand for Admission Request code (`arq`, range/enum: `bool`).
    pub arq: bool,
    /// Shorthand for Release Channel code (`rel`, range/enum: `bool`).
    pub rel: bool,
}

impl<'a> IpdcSpec {
    /// Applies a single parsed `ipdc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("recvseq", FieldVal::U64(v)) => {
                self.recvseq = Some(u8::try_from(*v).map_err(|_| "recvseq out of range")?)
            }
            ("sendseq", FieldVal::U64(v)) => {
                self.sendseq = Some(u8::try_from(*v).map_err(|_| "sendseq out of range")?)
            }
            ("transid", FieldVal::U64(v)) => {
                self.transid = Some(u32::try_from(*v).map_err(|_| "transid out of range")?)
            }
            ("msgcode", FieldVal::U64(v)) => {
                self.msgcode = Some(u16::try_from(*v).map_err(|_| "msgcode out of range")?)
            }
            ("protid", FieldVal::U64(v)) => {
                self.protid = Some(u8::try_from(*v).map_err(|_| "protid out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("tags", FieldVal::Bytes(v)) => self.tags = Some(v.clone()),
            ("keepalive", FieldVal::Flag) => self.keepalive = true,
            ("arq", FieldVal::Flag) => self.arq = true,
            ("rel", FieldVal::Flag) => self.rel = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! DTN TCP Convergence Layer (TCPCL v3/v4) (`tcpcl`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7242 (TCPCL v3) / RFC 9174 (TCPCL v4). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DTN TCP Convergence Layer (TCPCL v3/v4) (`tcpcl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpclSpec<'a> {
    /// TCPCL contact header magic (`magic`, range/enum: `4 ASCII bytes`).
    pub magic: Option<&'a str>,
    /// TCPCL version (3=RFC 7242, 4=RFC 9174) (`version`, range/enum: `3|4`).
    pub version: Option<u8>,
    /// Contact header flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// v3 keepalive interval (seconds) (`keepalive`, range/enum: `0..65535`).
    pub keepalive: Option<u16>,
    /// Message header type (`pkttype`, range/enum: `0..15`).
    pub pkttype: Option<u8>,
    /// Optional v3 local endpoint ID (`eid`, range/enum: `bytes`).
    pub eid: Option<&'a str>,
    /// Extension or message payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> TcpclSpec<'a> {
    /// Applies a single parsed `tcpcl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("keepalive", FieldVal::U64(v)) => {
                self.keepalive = Some(u16::try_from(*v).map_err(|_| "keepalive out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("eid", FieldVal::Str(v)) => self.eid = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

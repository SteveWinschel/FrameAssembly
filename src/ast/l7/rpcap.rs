//! Remote Packet Capture (RPCAP) (`rpcap`) Abstract Syntax Tree definitions.
//!
//! Standard: WinPcap/Npcap Remote Packet Capture Protocol (Wireshark packet-rpcap.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Remote Packet Capture (RPCAP) (`rpcap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RpcapSpec {
    /// RPCAP protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// RPCAP message type (2=FINDALLIF_REQ, 8=AUTH_REQ) (`msgtype`, range/enum: `1..255`).
    pub msgtype: Option<u8>,
    /// Message-specific value/status (`value`, range/enum: `0..65535`).
    pub value: Option<u16>,
    /// Body length in bytes (`length`, range/enum: `0..65535`).
    pub length: Option<u32>,
    /// RPCAP message payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RpcapSpec {
    /// Applies a single parsed `rpcap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("value", FieldVal::U64(v)) => {
                self.value = Some(u16::try_from(*v).map_err(|_| "value out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

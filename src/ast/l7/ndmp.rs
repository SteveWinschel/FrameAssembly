//! Network Data Management Protocol (NDMP) (`ndmp`) Abstract Syntax Tree definitions.
//!
//! Standard: SNIA NDMP v4 Specification. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Network Data Management Protocol (NDMP) (`ndmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NdmpSpec<'a> {
    /// NDMP protocol version (default 4) (`ndmpver`, range/enum: `2..=5`).
    pub ndmpver: Option<u32>,
    /// Message type (0=Request, 1=Reply) (`msgtype`, range/enum: `0..=1`).
    pub msgtype: Option<u32>,
    /// NDMP RPC message code (0x0502=NOTIFY_CONNECTION_STATUS, 0x0900=CONNECT_OPEN) (`message`, range/enum: `0x0000..=0xFFFF`).
    pub message: Option<u32>,
    /// NDMP header sequence number (`ndmpseq`, range/enum: `0..=4294967295`).
    pub ndmpseq: Option<u32>,
    /// Unix timestamp in NDMP header (`timestamp`, range/enum: `0..=4294967295`).
    pub timestamp: Option<u32>,
    /// Reply sequence number (`replyseq`, range/enum: `0..=4294967295`).
    pub replyseq: Option<u32>,
    /// NDMP error code (0=NDMP_NO_ERR) (`error`, range/enum: `0..=30`).
    pub error: Option<u32>,
    /// Connection status reason (0=CONNECTED, 1=SHUTDOWN, 2=REFUSED) (`reason`, range/enum: `0..=3`).
    pub reason: Option<u32>,
    /// Set RPC record-marking last-fragment bit (0x80000000) (`lastfrag`, range/enum: `true|false`).
    pub lastfrag: Option<bool>,
    /// Optional human-readable reason string (`textreason`, range/enum: `0..255 ASCII chars`).
    pub textreason: Option<&'a str>,
    /// Optional raw XDR message body (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> NdmpSpec<'a> {
    /// Applies a single parsed `ndmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ndmpver", FieldVal::U64(v)) => {
                self.ndmpver = Some(u32::try_from(*v).map_err(|_| "ndmpver out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("message", FieldVal::U64(v)) => {
                self.message = Some(u32::try_from(*v).map_err(|_| "message out of range")?)
            }
            ("ndmpseq", FieldVal::U64(v)) => {
                self.ndmpseq = Some(u32::try_from(*v).map_err(|_| "ndmpseq out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("replyseq", FieldVal::U64(v)) => {
                self.replyseq = Some(u32::try_from(*v).map_err(|_| "replyseq out of range")?)
            }
            ("error", FieldVal::U64(v)) => {
                self.error = Some(u32::try_from(*v).map_err(|_| "error out of range")?)
            }
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u32::try_from(*v).map_err(|_| "reason out of range")?)
            }
            ("lastfrag", FieldVal::Bool(v)) => self.lastfrag = Some(*v),
            ("lastfrag", FieldVal::Flag) => self.lastfrag = Some(true),
            ("textreason", FieldVal::Str(v)) => self.textreason = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

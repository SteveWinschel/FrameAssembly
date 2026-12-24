//! kNet Binary Networking Protocol (`knet`) Abstract Syntax Tree definitions.
//!
//! Standard: kNet Specification. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// kNet Binary Networking Protocol (`knet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KnetSpec {
    /// kNet datagram header flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Packet identifier (`pktid`, range/enum: `0..4294967295`).
    pub pktid: Option<u32>,
    /// Message identifier (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// Content ID (`contentid`, range/enum: `0..65535`).
    pub contentid: Option<u16>,
    /// Set in-order delivery flag (`inorder`, range/enum: `bool`).
    pub inorder: bool,
    /// Set reliable delivery flag (`reliable`, range/enum: `bool`).
    pub reliable: bool,
    /// Message shorthand: Ping (`ping`, range/enum: `bool`).
    pub ping: bool,
    /// Message shorthand: Pong (`pong`, range/enum: `bool`).
    pub pong: bool,
    /// Message shorthand: Disconnect (`disconnect`, range/enum: `bool`).
    pub disconnect: bool,
    /// Optional message body bytes (`body`, range/enum: `hex bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> KnetSpec {
    /// Applies a single parsed `knet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("pktid", FieldVal::U64(v)) => {
                self.pktid = Some(u32::try_from(*v).map_err(|_| "pktid out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("contentid", FieldVal::U64(v)) => {
                self.contentid = Some(u16::try_from(*v).map_err(|_| "contentid out of range")?)
            }
            ("inorder", FieldVal::Flag) => self.inorder = true,
            ("reliable", FieldVal::Flag) => self.reliable = true,
            ("ping", FieldVal::Flag) => self.ping = true,
            ("pong", FieldVal::Flag) => self.pong = true,
            ("disconnect", FieldVal::Flag) => self.disconnect = true,
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

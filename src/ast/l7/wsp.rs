//! WAP Wireless Session Protocol (`wsp`) Abstract Syntax Tree definitions.
//!
//! Standard: WAP-230-WSP. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// WAP Wireless Session Protocol (`wsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WspSpec<'a> {
    /// 1-byte Transaction ID (`tid`, range/enum: `0..255`).
    pub tid: Option<u8>,
    /// PDU type 0x40 (Get) (`get`, range/enum: `bool`).
    pub get: bool,
    /// PDU type 0x60 (Post) (`post`, range/enum: `bool`).
    pub post: bool,
    /// PDU type 0x04 (Reply) (`reply`, range/enum: `bool`).
    pub reply: bool,
    /// PDU type 0x01 (Connect) (`connect`, range/enum: `bool`).
    pub connect: bool,
    /// PDU type 0x02 (ConnectReply) (`connectreply`, range/enum: `bool`).
    pub connectreply: bool,
    /// PDU type 0x05 (Disconnect) (`disconnect`, range/enum: `bool`).
    pub disconnect: bool,
    /// PDU type 0x06 (Push) (`push`, range/enum: `bool`).
    pub push: bool,
    /// Raw WSP PDU type byte (`pdutype`, range/enum: `0..255`).
    pub pdutype: Option<u8>,
    /// Request URI for Get/Post (`uri`, range/enum: `ASCII`).
    pub uri: Option<&'a str>,
    /// WSP reply status (0x20=OK) (`status`, range/enum: `0..255`).
    pub status: Option<u8>,
    /// Well-known Content-Type code (`contenttype`, range/enum: `0..127`).
    pub contenttype: Option<u8>,
    /// Optional WSP response/POST body (`body`, range/enum: `hex bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> WspSpec<'a> {
    /// Applies a single parsed `wsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tid", FieldVal::U64(v)) => {
                self.tid = Some(u8::try_from(*v).map_err(|_| "tid out of range")?)
            }
            ("get", FieldVal::Flag) => self.get = true,
            ("post", FieldVal::Flag) => self.post = true,
            ("reply", FieldVal::Flag) => self.reply = true,
            ("connect", FieldVal::Flag) => self.connect = true,
            ("connectreply", FieldVal::Flag) => self.connectreply = true,
            ("disconnect", FieldVal::Flag) => self.disconnect = true,
            ("push", FieldVal::Flag) => self.push = true,
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("contenttype", FieldVal::U64(v)) => {
                self.contenttype = Some(u8::try_from(*v).map_err(|_| "contenttype out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

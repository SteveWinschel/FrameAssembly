//! SoulSeek P2P Protocol (`slsk`) Abstract Syntax Tree definitions.
//!
//! Standard: SoulSeek Client-Server Binary Protocol (TCP 2234/2240/5534). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SoulSeek P2P Protocol (`slsk`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlskSpec<'a> {
    /// SoulSeek message code (1=Login, 2=SetWaitPort, 3=GetPeerAddress, 13=JoinRoom, 22=SayChatroom, 26=FileSearch) (`msgcode`, range/enum: `1..1000`).
    pub msgcode: Option<u32>,
    /// Account username (Login/GetPeerAddress) (`username`, range/enum: `utf8`).
    pub username: Option<&'a str>,
    /// Account password (Login) (`password`, range/enum: `utf8`).
    pub password: Option<&'a str>,
    /// SoulSeek client version integer (`clientver`, range/enum: `1..1000`).
    pub clientver: Option<u32>,
    /// Peer listening port (SetWaitPort) (`waitport`, range/enum: `1..65535`).
    pub waitport: Option<u32>,
    /// Chat room name (`roomname`, range/enum: `utf8`).
    pub roomname: Option<&'a str>,
    /// Chat message text (`chattext`, range/enum: `utf8`).
    pub chattext: Option<&'a str>,
    /// Search/transfer token (`token`, range/enum: `0..4294967295`).
    pub token: Option<u32>,
    /// File search query string (`query`, range/enum: `utf8`).
    pub query: Option<&'a str>,
    /// Raw message payload bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> SlskSpec<'a> {
    /// Applies a single parsed `slsk` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgcode", FieldVal::U64(v)) => {
                self.msgcode = Some(u32::try_from(*v).map_err(|_| "msgcode out of range")?)
            }
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("clientver", FieldVal::U64(v)) => {
                self.clientver = Some(u32::try_from(*v).map_err(|_| "clientver out of range")?)
            }
            ("waitport", FieldVal::U64(v)) => {
                self.waitport = Some(u32::try_from(*v).map_err(|_| "waitport out of range")?)
            }
            ("roomname", FieldVal::Str(v)) => self.roomname = Some(*v),
            ("chattext", FieldVal::Str(v)) => self.chattext = Some(*v),
            ("token", FieldVal::U64(v)) => {
                self.token = Some(u32::try_from(*v).map_err(|_| "token out of range")?)
            }
            ("query", FieldVal::Str(v)) => self.query = Some(*v),
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

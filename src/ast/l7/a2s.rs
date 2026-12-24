//! Valve Source Engine Query (A2S) (`a2s`) Abstract Syntax Tree definitions.
//!
//! Standard: Valve Developer Wiki Server Queries (<https://developer.valvesoftware.com/wiki/Server_queries>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Valve Source Engine Query (A2S) (`a2s`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct A2sSpec<'a> {
    /// 0x54=A2S_INFO, 0x55=A2S_PLAYER, 0x56=A2S_RULES, 0x49=S2A_INFO (`pkttype`, range/enum: `0x41..=0x56`).
    pub pkttype: Option<u8>,
    /// Query string for A2S_INFO (`payloadstr`, range/enum: `0..256 bytes`).
    pub payloadstr: Option<&'a str>,
    /// Challenge number (`challenge`, range/enum: `-2^31..2^31-1`).
    pub challenge: Option<i32>,
    /// Response protocol version (`protocol`, range/enum: `0..=255`).
    pub protocol: Option<u8>,
    /// Server hostname (`hostname`, range/enum: `UTF-8`).
    pub hostname: Option<&'a str>,
    /// Current map name (`mapname`, range/enum: `UTF-8`).
    pub mapname: Option<&'a str>,
    /// Current players (`players`, range/enum: `0..=255`).
    pub players: Option<u8>,
    /// Max players (`maxplayers`, range/enum: `0..=255`).
    pub maxplayers: Option<u8>,
}

impl<'a> A2sSpec<'a> {
    /// Applies a single parsed `a2s` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("payloadstr", FieldVal::Str(v)) => self.payloadstr = Some(*v),
            ("challenge", FieldVal::I64(v)) => {
                self.challenge = Some(i32::try_from(*v).map_err(|_| "challenge out of range")?);
            }
            ("protocol", FieldVal::U64(v)) => {
                self.protocol = Some(u8::try_from(*v).map_err(|_| "protocol out of range")?);
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("mapname", FieldVal::Str(v)) => self.mapname = Some(*v),
            ("players", FieldVal::U64(v)) => {
                self.players = Some(u8::try_from(*v).map_err(|_| "players out of range")?);
            }
            ("maxplayers", FieldVal::U64(v)) => {
                self.maxplayers = Some(u8::try_from(*v).map_err(|_| "maxplayers out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

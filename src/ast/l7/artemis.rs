//! Apache ActiveMQ Artemis Core Protocol (`artemis`) Abstract Syntax Tree definitions.
//!
//! Standard: Apache ActiveMQ Artemis Core Wire Protocol (TCP 5445). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Apache ActiveMQ Artemis Core Protocol (`artemis`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArtemisSpec<'a> {
    /// Packet body length (`length`, range/enum: `5..65535`).
    pub length: Option<u32>,
    /// Core packet type (0x47=PING, 0x10=CREATE_SESSION, ...) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Shorthand for PING (0x47) (`ping`, range/enum: `bool`).
    pub ping: Option<bool>,
    /// Channel identifier (`channelid`, range/enum: `0..2^64-1`).
    pub channelid: Option<u64>,
    /// Connection TTL in PING (`ttlval`, range/enum: `0..2^64-1`).
    pub ttlval: Option<u64>,
    /// Session name (`sessionname`, range/enum: `UTF-8`).
    pub sessionname: Option<&'a str>,
    /// Queue/address name (`queue`, range/enum: `UTF-8`).
    pub queue: Option<&'a str>,
    /// Session username (`username`, range/enum: `UTF-8`).
    pub username: Option<&'a str>,
    /// Session password (`password`, range/enum: `UTF-8`).
    pub password: Option<&'a str>,
    /// Client ID (`clientid`, range/enum: `UTF-8`).
    pub clientid: Option<&'a str>,
}

impl<'a> ArtemisSpec<'a> {
    /// Applies a single parsed `artemis` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("ping", FieldVal::Bool(v)) => self.ping = Some(*v),
            ("ping", FieldVal::Flag) => self.ping = Some(true),
            ("channelid", FieldVal::U64(v)) => self.channelid = Some(*v),
            ("ttlval", FieldVal::U64(v)) => self.ttlval = Some(*v),
            ("sessionname", FieldVal::Str(v)) => self.sessionname = Some(*v),
            ("queue", FieldVal::Str(v)) => self.queue = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("clientid", FieldVal::Str(v)) => self.clientid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

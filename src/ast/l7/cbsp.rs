//! Cell Broadcast Service Protocol (`cbsp`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 48.049. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Cell Broadcast Service Protocol (`cbsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CbspSpec {
    /// Message type 0x10 (RESET) (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Message type 0x11 (RESET COMPLETE) (`resetcomplete`, range/enum: `bool`).
    pub resetcomplete: bool,
    /// Message type 0x13 (KEEP-ALIVE) (`keepalive`, range/enum: `bool`).
    pub keepalive: bool,
    /// Message type 0x14 (KEEP-ALIVE COMPLETE) (`keepalivecomp`, range/enum: `bool`).
    pub keepalivecomp: bool,
    /// Message type 0x01 (WRITE-REPLACE) (`writereplace`, range/enum: `bool`).
    pub writereplace: bool,
    /// Message type 0x04 (KILL) (`kill`, range/enum: `bool`).
    pub kill: bool,
    /// Message type 0x07 (LOAD QUERY) (`loadquery`, range/enum: `bool`).
    pub loadquery: bool,
    /// Message type 0x0A (MESSAGE STATUS QUERY) (`msgstatus`, range/enum: `bool`).
    pub msgstatus: bool,
    /// Message type 0x0E (RESTART) (`restart`, range/enum: `bool`).
    pub restart: bool,
    /// Message type 0x0F (FAILURE) (`failure`, range/enum: `bool`).
    pub failure: bool,
    /// CBSP message type octet (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Keep-alive repetition period IE (`repperiod`, range/enum: `0..255`).
    pub repperiod: Option<u8>,
    /// Message Identifier IE (0x01) (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// Serial Number IE (0x02) (`serialnum`, range/enum: `0..65535`).
    pub serialnum: Option<u16>,
}

impl<'a> CbspSpec {
    /// Applies a single parsed `cbsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("reset", FieldVal::Flag) => self.reset = true,
            ("resetcomplete", FieldVal::Flag) => self.resetcomplete = true,
            ("keepalive", FieldVal::Flag) => self.keepalive = true,
            ("keepalivecomp", FieldVal::Flag) => self.keepalivecomp = true,
            ("writereplace", FieldVal::Flag) => self.writereplace = true,
            ("kill", FieldVal::Flag) => self.kill = true,
            ("loadquery", FieldVal::Flag) => self.loadquery = true,
            ("msgstatus", FieldVal::Flag) => self.msgstatus = true,
            ("restart", FieldVal::Flag) => self.restart = true,
            ("failure", FieldVal::Flag) => self.failure = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("repperiod", FieldVal::U64(v)) => {
                self.repperiod = Some(u8::try_from(*v).map_err(|_| "repperiod out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("serialnum", FieldVal::U64(v)) => {
                self.serialnum = Some(u16::try_from(*v).map_err(|_| "serialnum out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

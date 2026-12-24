//! EPCglobal Low Level Reader Protocol (`llrp`) Abstract Syntax Tree definitions.
//!
//! Standard: GS1 EPCglobal LLRP v1.0.1. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// EPCglobal Low Level Reader Protocol (`llrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LlrpSpec {
    /// Type 62 (KEEPALIVE) (`keepalive`, range/enum: `bool`).
    pub keepalive: bool,
    /// Type 72 (KEEPALIVE_ACK) (`keepaliveack`, range/enum: `bool`).
    pub keepaliveack: bool,
    /// Type 1 (GET_READER_CAPABILITIES) (`getreadercaps`, range/enum: `bool`).
    pub getreadercaps: bool,
    /// Type 2 (GET_READER_CONFIG) (`getreaderconf`, range/enum: `bool`).
    pub getreaderconf: bool,
    /// Type 3 (SET_READER_CONFIG) (`setreaderconf`, range/enum: `bool`).
    pub setreaderconf: bool,
    /// Type 20 (ADD_ROSPEC) (`addrospec`, range/enum: `bool`).
    pub addrospec: bool,
    /// Type 24 (ENABLE_ROSPEC) (`enablerospec`, range/enum: `bool`).
    pub enablerospec: bool,
    /// Type 22 (START_ROSPEC) (`startrospec`, range/enum: `bool`).
    pub startrospec: bool,
    /// Type 23 (STOP_ROSPEC) (`stoprospec`, range/enum: `bool`).
    pub stoprospec: bool,
    /// Type 63 (READER_EVENT_NOTIFICATION) (`readernotify`, range/enum: `bool`).
    pub readernotify: bool,
    /// Type 61 (RO_ACCESS_REPORT) (`roaccessrpt`, range/enum: `bool`).
    pub roaccessrpt: bool,
    /// 3-bit LLRP version (1=1.0.1, 2=1.1) (`version`, range/enum: `1..2`).
    pub version: Option<u8>,
    /// 10-bit LLRP message type (`msgtype`, range/enum: `0..1023`).
    pub msgtype: Option<u16>,
    /// 32-bit Message ID (`msgid`, range/enum: `0..4294967295`).
    pub msgid: Option<u32>,
}

impl<'a> LlrpSpec {
    /// Applies a single parsed `llrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("keepalive", FieldVal::Flag) => self.keepalive = true,
            ("keepaliveack", FieldVal::Flag) => self.keepaliveack = true,
            ("getreadercaps", FieldVal::Flag) => self.getreadercaps = true,
            ("getreaderconf", FieldVal::Flag) => self.getreaderconf = true,
            ("setreaderconf", FieldVal::Flag) => self.setreaderconf = true,
            ("addrospec", FieldVal::Flag) => self.addrospec = true,
            ("enablerospec", FieldVal::Flag) => self.enablerospec = true,
            ("startrospec", FieldVal::Flag) => self.startrospec = true,
            ("stoprospec", FieldVal::Flag) => self.stoprospec = true,
            ("readernotify", FieldVal::Flag) => self.readernotify = true,
            ("roaccessrpt", FieldVal::Flag) => self.roaccessrpt = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

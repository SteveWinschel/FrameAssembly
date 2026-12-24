//! V5.2-User Adaptation Layer (`v5ua`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3807. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;

/// V5.2-User Adaptation Layer (`v5ua`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct V5uaSpec<'a> {
    /// Set message class=3, type=1 (ASP Up) (`aspup`, range/enum: `bool`).
    pub aspup: bool,
    /// Set message class=3, type=4 (ASP Up Ack) (`aspupack`, range/enum: `bool`).
    pub aspupack: bool,
    /// Set message class=3, type=2 (ASP Down) (`aspdown`, range/enum: `bool`).
    pub aspdown: bool,
    /// Set message class=3, type=5 (ASP Down Ack) (`aspdownack`, range/enum: `bool`).
    pub aspdownack: bool,
    /// Set message class=3, type=3 (Heartbeat) (`beat`, range/enum: `bool`).
    pub beat: bool,
    /// Set message class=3, type=6 (Heartbeat Ack) (`beatack`, range/enum: `bool`).
    pub beatack: bool,
    /// Set message class=4, type=1 (ASP Active) (`aspactive`, range/enum: `bool`).
    pub aspactive: bool,
    /// Set message class=4, type=3 (ASP Active Ack) (`aspactiveack`, range/enum: `bool`).
    pub aspactiveack: bool,
    /// SIGTRAN common header version field (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// SIGTRAN common header message class (`msgclass`, range/enum: `0..255`).
    pub msgclass: Option<u8>,
    /// SIGTRAN common header message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Reserved octet in 8-byte common header (`spare`, range/enum: `0..255`).
    pub spare: Option<u8>,
    /// Optional ASP Identifier TLV (tag 0x0011) (`aspid`, range/enum: `0..4294967295`).
    pub aspid: Option<u32>,
    /// Optional Info String TLV (tag 0x0004) (`infostr`, range/enum: `UTF-8`).
    pub infostr: Option<&'a str>,
    /// Integer Interface Identifier TLV (tag 0x0001) (`iid`, range/enum: `0..4294967295`).
    pub iid: Option<u32>,
    /// Envelope Function Address parameter (tag 0x0081) (`efaddr`, range/enum: `0..65535`).
    pub efaddr: Option<u16>,
}

impl<'a> V5uaSpec<'a> {
    /// Applies a single parsed `v5ua` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("aspup", FieldVal::Flag) => self.aspup = true,
            ("aspupack", FieldVal::Flag) => self.aspupack = true,
            ("aspdown", FieldVal::Flag) => self.aspdown = true,
            ("aspdownack", FieldVal::Flag) => self.aspdownack = true,
            ("beat", FieldVal::Flag) => self.beat = true,
            ("beatack", FieldVal::Flag) => self.beatack = true,
            ("aspactive", FieldVal::Flag) => self.aspactive = true,
            ("aspactiveack", FieldVal::Flag) => self.aspactiveack = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgclass", FieldVal::U64(v)) => {
                self.msgclass = Some(u8::try_from(*v).map_err(|_| "msgclass out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("spare", FieldVal::U64(v)) => {
                self.spare = Some(u8::try_from(*v).map_err(|_| "spare out of range")?)
            }
            ("aspid", FieldVal::U64(v)) => {
                self.aspid = Some(u32::try_from(*v).map_err(|_| "aspid out of range")?)
            }
            ("infostr", FieldVal::Str(v)) => self.infostr = Some(*v),
            ("iid", FieldVal::U64(v)) => {
                self.iid = Some(u32::try_from(*v).map_err(|_| "iid out of range")?)
            }
            ("efaddr", FieldVal::U64(v)) => {
                self.efaddr = Some(u16::try_from(*v).map_err(|_| "efaddr out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

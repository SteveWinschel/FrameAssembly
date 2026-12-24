//! 29West LBM Topic Resolution (`lbmr`) Abstract Syntax Tree definitions.
//!
//! Standard: Informatica Ultra Messaging (29West) LBMR Wire Protocol (UDP 12965). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// 29West LBM Topic Resolution (`lbmr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LbmrSpec<'a> {
    /// LBMR header version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// LBMR message type (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// Options present bit (`opts`, range/enum: `flag`).
    pub opts: Option<bool>,
    /// Topic Query Record count (`tqrs`, range/enum: `0..255`).
    pub tqrs: Option<u8>,
    /// Topic Information Record count (`tirs`, range/enum: `0..65535`).
    pub tirs: Option<u16>,
    /// Queue Query Record count (`qqrs`, range/enum: `0..255`).
    pub qqrs: Option<u8>,
    /// Queue Information Record count (`qirs`, range/enum: `0..65535`).
    pub qirs: Option<u16>,
    /// Topic name in TQR/TIR (`topic`, range/enum: `0..128 bytes`).
    pub topic: Option<&'a str>,
    /// Transport session ID (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// Advertised transport source port (`txport`, range/enum: `0..65535`).
    pub txport: Option<u16>,
}

impl<'a> LbmrSpec<'a> {
    /// Applies a single parsed `lbmr` modifier onto this specification.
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
            ("opts", FieldVal::Bool(v)) => self.opts = Some(*v),
            ("opts", FieldVal::Flag) => self.opts = Some(true),
            ("tqrs", FieldVal::U64(v)) => {
                self.tqrs = Some(u8::try_from(*v).map_err(|_| "tqrs out of range")?);
            }
            ("tirs", FieldVal::U64(v)) => {
                self.tirs = Some(u16::try_from(*v).map_err(|_| "tirs out of range")?);
            }
            ("qqrs", FieldVal::U64(v)) => {
                self.qqrs = Some(u8::try_from(*v).map_err(|_| "qqrs out of range")?);
            }
            ("qirs", FieldVal::U64(v)) => {
                self.qirs = Some(u16::try_from(*v).map_err(|_| "qirs out of range")?);
            }
            ("topic", FieldVal::Str(v)) => self.topic = Some(*v),
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("txport", FieldVal::U64(v)) => {
                self.txport = Some(u16::try_from(*v).map_err(|_| "txport out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

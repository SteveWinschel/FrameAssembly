//! Link Management Protocol (GMPLS) (`lmp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4204. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Link Management Protocol (GMPLS) (`lmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LmpSpec {
    /// Message Type 7 (Hello) (`hello`, range/enum: `bool`).
    pub hello: bool,
    /// Message Type 1 (Config) (`config`, range/enum: `bool`).
    pub config: bool,
    /// Message Type 2 (ConfigAck) (`configack`, range/enum: `bool`).
    pub configack: bool,
    /// Message Type 3 (ConfigNack) (`confignack`, range/enum: `bool`).
    pub confignack: bool,
    /// Message Type 5 (BeginVerify) (`beginverify`, range/enum: `bool`).
    pub beginverify: bool,
    /// Message Type 6 (EndVerify) (`endverify`, range/enum: `bool`).
    pub endverify: bool,
    /// Message Type 13 (LinkSummary) (`linksummary`, range/enum: `bool`).
    pub linksummary: bool,
    /// 4-bit LMP version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// LMP flags octet (bit 0=ControlChannelDown, bit 1=LMP Restart) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// LMP message type (`msgtype`, range/enum: `1..20`).
    pub msgtype: Option<u8>,
    /// Hello TxSeqNum (`txseq`, range/enum: `0..4294967295`).
    pub txseq: Option<u32>,
    /// Hello RcvSeqNum (`rcvseq`, range/enum: `0..4294967295`).
    pub rcvseq: Option<u32>,
}

impl<'a> LmpSpec {
    /// Applies a single parsed `lmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hello", FieldVal::Flag) => self.hello = true,
            ("config", FieldVal::Flag) => self.config = true,
            ("configack", FieldVal::Flag) => self.configack = true,
            ("confignack", FieldVal::Flag) => self.confignack = true,
            ("beginverify", FieldVal::Flag) => self.beginverify = true,
            ("endverify", FieldVal::Flag) => self.endverify = true,
            ("linksummary", FieldVal::Flag) => self.linksummary = true,
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("txseq", FieldVal::U64(v)) => {
                self.txseq = Some(u32::try_from(*v).map_err(|_| "txseq out of range")?)
            }
            ("rcvseq", FieldVal::U64(v)) => {
                self.rcvseq = Some(u32::try_from(*v).map_err(|_| "rcvseq out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

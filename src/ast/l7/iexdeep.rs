//! IEX-TP Market Data Transport Protocol (`iexdeep`) Abstract Syntax Tree definitions.
//!
//! Standard: IEX-TP v1.0 Spec (<https://iextrading.com/docs/IEX%20Transport%20Specification.pdf>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEX-TP Market Data Transport Protocol (`iexdeep`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IexdeepSpec {
    /// IEX-TP version (1) (`version`, range/enum: `1..=1`).
    pub version: Option<u8>,
    /// 0x8003=TOPS, 0x8004=DEEP (`protocolid`, range/enum: `0x8003|0x8004`).
    pub protocolid: Option<u16>,
    /// Channel ID (`channelid`, range/enum: `0..2^32-1`).
    pub channelid: Option<u32>,
    /// Session ID (`sessionid`, range/enum: `0..2^32-1`).
    pub sessionid: Option<u32>,
    /// Payload length LE (`paylen`, range/enum: `0..=1460`).
    pub paylen: Option<u16>,
    /// Number of messages in block (`msgcount`, range/enum: `0..=255`).
    pub msgcount: Option<u16>,
    /// Stream byte offset (`streamoffset`, range/enum: `0..2^64-1`).
    pub streamoffset: Option<u64>,
    /// First message sequence number (`firstseq`, range/enum: `0..2^64-1`).
    pub firstseq: Option<u64>,
    /// Send timestamp ns (`sendtime`, range/enum: `0..2^64-1`).
    pub sendtime: Option<u64>,
    /// Message blocks (`body`, range/enum: `0..1460 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> IexdeepSpec {
    /// Applies a single parsed `iexdeep` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("protocolid", FieldVal::U64(v)) => {
                self.protocolid = Some(u16::try_from(*v).map_err(|_| "protocolid out of range")?);
            }
            ("channelid", FieldVal::U64(v)) => {
                self.channelid = Some(u32::try_from(*v).map_err(|_| "channelid out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?);
            }
            ("msgcount", FieldVal::U64(v)) => {
                self.msgcount = Some(u16::try_from(*v).map_err(|_| "msgcount out of range")?);
            }
            ("streamoffset", FieldVal::U64(v)) => self.streamoffset = Some(*v),
            ("firstseq", FieldVal::U64(v)) => self.firstseq = Some(*v),
            ("sendtime", FieldVal::U64(v)) => self.sendtime = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

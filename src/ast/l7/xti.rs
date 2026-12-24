//! Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI) (`xti`) Abstract Syntax Tree definitions.
//!
//! Standard: Deutsche Börse T7 Enhanced Cash Trading Interface 10.0 (XTI). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI) (`xti`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XtiSpec {
    /// ETI/XTI binary message template ID (10011=Heartbeat, 10000=LogonRequest, 10100=NewOrderSingle) (`templateid`, range/enum: `10000..=10999`).
    pub templateid: Option<u16>,
    /// Total message length in bytes (8-byte aligned; auto-computed if omitted) (`bodylen`, range/enum: `8..=65536`).
    pub bodylen: Option<u32>,
    /// Header MsgSeqNum for request/response ordering (`msgseqnum`, range/enum: `0..=4294967295`).
    pub msgseqnum: Option<u32>,
    /// Header NetworkMsgID (bytes 6..14) (`networkmsgid`, range/enum: `8 bytes hex`).
    pub networkmsgid: Option<Vec<u8>>,
    /// PartyIDSessionID assigned by exchange gateway (`sessionid`, range/enum: `0..=4294967295`).
    pub sessionid: Option<u32>,
    /// Application sub-identifier / partition ID (`applsubid`, range/enum: `0..=4294967295`).
    pub applsubid: Option<u32>,
    /// Matching engine partition ID (`partitionid`, range/enum: `0..=65535`).
    pub partitionid: Option<u16>,
    /// Application stream ID (Trades/Orders/Session) (`applid`, range/enum: `0..=255`).
    pub applid: Option<u8>,
    /// Heartbeat interval in milliseconds (logon) (`heartbtint`, range/enum: `1000..=600000`).
    pub heartbtint: Option<u32>,
    /// Numeric SenderCompID / Member session (`sendercompid`, range/enum: `0..=4294967295`).
    pub sendercompid: Option<u32>,
    /// Numeric client order ID (`clordid`, range/enum: `0..=18446744073709551615`).
    pub clordid: Option<u64>,
    /// Numeric instrument SecurityID (`securityid`, range/enum: `i64`).
    pub securityid: Option<i64>,
}

impl<'a> XtiSpec {
    /// Applies a single parsed `xti` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("templateid", FieldVal::U64(v)) => {
                self.templateid = Some(u16::try_from(*v).map_err(|_| "templateid out of range")?)
            }
            ("bodylen", FieldVal::U64(v)) => {
                self.bodylen = Some(u32::try_from(*v).map_err(|_| "bodylen out of range")?)
            }
            ("msgseqnum", FieldVal::U64(v)) => {
                self.msgseqnum = Some(u32::try_from(*v).map_err(|_| "msgseqnum out of range")?)
            }
            ("networkmsgid", FieldVal::Bytes(v)) => self.networkmsgid = Some(v.clone()),
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("applsubid", FieldVal::U64(v)) => {
                self.applsubid = Some(u32::try_from(*v).map_err(|_| "applsubid out of range")?)
            }
            ("partitionid", FieldVal::U64(v)) => {
                self.partitionid = Some(u16::try_from(*v).map_err(|_| "partitionid out of range")?)
            }
            ("applid", FieldVal::U64(v)) => {
                self.applid = Some(u8::try_from(*v).map_err(|_| "applid out of range")?)
            }
            ("heartbtint", FieldVal::U64(v)) => {
                self.heartbtint = Some(u32::try_from(*v).map_err(|_| "heartbtint out of range")?)
            }
            ("sendercompid", FieldVal::U64(v)) => {
                self.sendercompid =
                    Some(u32::try_from(*v).map_err(|_| "sendercompid out of range")?)
            }
            ("clordid", FieldVal::U64(v)) => self.clordid = Some(*v),
            ("securityid", FieldVal::I64(v)) => self.securityid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

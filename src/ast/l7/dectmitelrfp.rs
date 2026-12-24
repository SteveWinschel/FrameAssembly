//! Mitel DECT RFP/OMM Control (`dectmitelrfp`) Abstract Syntax Tree definitions.
//!
//! Standard: Mitel/Aastra RFP/OMM Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Mitel DECT RFP/OMM Control (`dectmitelrfp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DectmitelrfpSpec {
    /// Message type 0x0002 (CONTROL-NACK) (`nack`, range/enum: `bool`).
    pub nack: bool,
    /// Message type 0x0001 (CONTROL-ACK) (`ctrlack`, range/enum: `bool`).
    pub ctrlack: bool,
    /// Message type 0x0003 (CONTROL-HEARTBEAT) (`heartbeat`, range/enum: `bool`).
    pub heartbeat: bool,
    /// 2-byte RFP/OMM message type (`msgtype`, range/enum: `0..65535`).
    pub msgtype: Option<u16>,
    /// 2-byte Call ID (`callid`, range/enum: `0..65535`).
    pub callid: Option<u16>,
    /// 4-byte reject reason code (`rejectreason`, range/enum: `0..4294967295`).
    pub rejectreason: Option<u32>,
    /// Optional RFP identifier (`rfpid`, range/enum: `0..4294967295`).
    pub rfpid: Option<u32>,
    /// Optional trailing message payload bytes (`body`, range/enum: `hex bytes`).
    pub body: Option<Vec<u8>>,
    /// Length field override (`msglen`, range/enum: `0..65535`).
    pub msglen: Option<u16>,
    /// Inner message type/version word (`version`, range/enum: `0..65535`).
    pub version: Option<u16>,
}

impl<'a> DectmitelrfpSpec {
    /// Applies a single parsed `dectmitelrfp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nack", FieldVal::Flag) => self.nack = true,
            ("ctrlack", FieldVal::Flag) => self.ctrlack = true,
            ("heartbeat", FieldVal::Flag) => self.heartbeat = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("callid", FieldVal::U64(v)) => {
                self.callid = Some(u16::try_from(*v).map_err(|_| "callid out of range")?)
            }
            ("rejectreason", FieldVal::U64(v)) => {
                self.rejectreason =
                    Some(u32::try_from(*v).map_err(|_| "rejectreason out of range")?)
            }
            ("rfpid", FieldVal::U64(v)) => {
                self.rfpid = Some(u32::try_from(*v).map_err(|_| "rfpid out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u16::try_from(*v).map_err(|_| "msglen out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

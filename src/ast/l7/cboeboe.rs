//! Cboe Binary Order Entry (BOE v2) (`cboeboe`) Abstract Syntax Tree definitions.
//!
//! Standard: Cboe BOE v2 Specification (<https://www.cboe.com/us/equities/support/technical/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Cboe Binary Order Entry (BOE v2) (`cboeboe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CboeboeSpec {
    /// StartOfMessage marker (0xBA 0xBA) (`startmarker`, range/enum: `0xBABA..=0xBABA`).
    pub startmarker: Option<u16>,
    /// MessageLength LE excluding StartOfMessage (`msglen`, range/enum: `8..=65535`).
    pub msglen: Option<u16>,
    /// MessageType (0x09=ClientHeartbeat, 0x37=LoginReq, 0x38=NewOrder) (`msgtype`, range/enum: `0x01..=0xFF`).
    pub msgtype: Option<u8>,
    /// MatchingUnit (`matchingunit`, range/enum: `0..=255`).
    pub matchingunit: Option<u8>,
    /// SequenceNumber LE (`seqno`, range/enum: `0..2^32-1`).
    pub seqno: Option<u32>,
    /// BOE message body (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> CboeboeSpec {
    /// Applies a single parsed `cboeboe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("startmarker", FieldVal::U64(v)) => {
                self.startmarker = Some(u16::try_from(*v).map_err(|_| "startmarker out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u16::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("matchingunit", FieldVal::U64(v)) => {
                self.matchingunit =
                    Some(u8::try_from(*v).map_err(|_| "matchingunit out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

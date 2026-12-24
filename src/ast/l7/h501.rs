//! ITU-T H.501 Mobility (`h501`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Recommendation H.501 (Annex G). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ITU-T H.501 Mobility (`h501`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct H501Spec<'a> {
    /// H.501 Message body choice index (0=serviceRequest, 1=serviceConfirmation, ...) (`msgtype`, range/enum: `0..31`).
    pub msgtype: Option<u8>,
    /// CommonMessageHeader sequenceNumber (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// annexGversion field (`annexgver`, range/enum: `0..15`).
    pub annexgver: Option<u8>,
    /// Optional hopCount value (`hopcount`, range/enum: `0..255`).
    pub hopcount: Option<u8>,
    /// Optional replyAddress TransportAddress (`replyaddr`, range/enum: `0..64 bytes`).
    pub replyaddr: Option<&'a str>,
    /// Include nonStandardData placeholder element (`nonstandard`, range/enum: `flag`).
    pub nonstandard: Option<bool>,
    /// Raw Aligned PER H.501 PDU override (`perbytes`, range/enum: `2..512 bytes`).
    pub perbytes: Option<Vec<u8>>,
}

impl<'a> H501Spec<'a> {
    /// Applies a single parsed `h501` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("annexgver", FieldVal::U64(v)) => {
                self.annexgver = Some(u8::try_from(*v).map_err(|_| "annexgver out of range")?);
            }
            ("hopcount", FieldVal::U64(v)) => {
                self.hopcount = Some(u8::try_from(*v).map_err(|_| "hopcount out of range")?);
            }
            ("replyaddr", FieldVal::Str(v)) => self.replyaddr = Some(*v),
            ("nonstandard", FieldVal::Bool(v)) => self.nonstandard = Some(*v),
            ("nonstandard", FieldVal::Flag) => self.nonstandard = Some(true),
            ("perbytes", FieldVal::Bytes(v)) => self.perbytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

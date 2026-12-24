//! ITU-T H.245 Multimedia Control (`h245`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Recommendation H.245 (Control Protocol for Multimedia Communication). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ITU-T H.245 Multimedia Control (`h245`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct H245Spec {
    /// Top-level choice (0=request, 1=response, 2=command, 3=indication) (`pdutype`, range/enum: `0..3`).
    pub pdutype: Option<u8>,
    /// Message choice index within top-level branch (e.g., 1=masterSlaveDeterminationAck) (`msgchoice`, range/enum: `0..31`).
    pub msgchoice: Option<u8>,
    /// Master/Slave decision nibble (`decision`, range/enum: `0..1`).
    pub decision: Option<u8>,
    /// Wrap in RFC 1006 4-byte TPKT header (default true for TCP) (`tpkt`, range/enum: `flag`).
    pub tpkt: Option<bool>,
    /// Raw Aligned PER H.245 payload override (`perbytes`, range/enum: `1..512 bytes`).
    pub perbytes: Option<Vec<u8>>,
}

impl<'a> H245Spec {
    /// Applies a single parsed `h245` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("msgchoice", FieldVal::U64(v)) => {
                self.msgchoice = Some(u8::try_from(*v).map_err(|_| "msgchoice out of range")?);
            }
            ("decision", FieldVal::U64(v)) => {
                self.decision = Some(u8::try_from(*v).map_err(|_| "decision out of range")?);
            }
            ("tpkt", FieldVal::Bool(v)) => self.tpkt = Some(*v),
            ("tpkt", FieldVal::Flag) => self.tpkt = Some(true),
            ("perbytes", FieldVal::Bytes(v)) => self.perbytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

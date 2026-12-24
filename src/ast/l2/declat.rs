//! DEC Local Area Transport (LAT) (`declat`) Abstract Syntax Tree definitions.
//!
//! Standard: DEC LAT Protocol Specification v5.2. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// DEC Local Area Transport (LAT) (`declat`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeclatSpec {
    /// LAT message type (0=Run, 1=Start, 2=Stop, 10=Service, 12=Command, 13=Status) (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// Response requested flag (`rrf`, range/enum: `bool`).
    pub rrf: Option<bool>,
    /// From-master flag (`master`, range/enum: `bool`).
    pub master: Option<bool>,
    /// Number of multiplexed terminal slots (`numslots`, range/enum: `0..255`).
    pub numslots: Option<u8>,
    /// Destination connection ID (`dstconn`, range/enum: `0..65535`).
    pub dstconn: Option<u16>,
    /// Source connection ID (`srcconn`, range/enum: `0..65535`).
    pub srcconn: Option<u16>,
    /// Next message sequence number (`nextseq`, range/enum: `0..255`).
    pub nextseq: Option<u8>,
    /// Last acknowledged sequence number (`ackseq`, range/enum: `0..255`).
    pub ackseq: Option<u8>,
    /// Shorthand for msgtype=0 (`run`, range/enum: `bool`).
    pub run: Option<bool>,
    /// Shorthand for msgtype=1 (`start`, range/enum: `bool`).
    pub start: Option<bool>,
    /// Shorthand for msgtype=2 (`stop`, range/enum: `bool`).
    pub stop: Option<bool>,
    /// Shorthand for msgtype=10 (`service`, range/enum: `bool`).
    pub service: Option<bool>,
}

impl<'a> DeclatSpec {
    /// Applies a single parsed `declat` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("rrf", FieldVal::Bool(v)) => self.rrf = Some(*v),
            ("rrf", FieldVal::Flag) => self.rrf = Some(true),
            ("master", FieldVal::Bool(v)) => self.master = Some(*v),
            ("master", FieldVal::Flag) => self.master = Some(true),
            ("numslots", FieldVal::U64(v)) => {
                self.numslots = Some(u8::try_from(*v).map_err(|_| "numslots out of range")?)
            }
            ("dstconn", FieldVal::U64(v)) => {
                self.dstconn = Some(u16::try_from(*v).map_err(|_| "dstconn out of range")?)
            }
            ("srcconn", FieldVal::U64(v)) => {
                self.srcconn = Some(u16::try_from(*v).map_err(|_| "srcconn out of range")?)
            }
            ("nextseq", FieldVal::U64(v)) => {
                self.nextseq = Some(u8::try_from(*v).map_err(|_| "nextseq out of range")?)
            }
            ("ackseq", FieldVal::U64(v)) => {
                self.ackseq = Some(u8::try_from(*v).map_err(|_| "ackseq out of range")?)
            }
            ("run", FieldVal::Bool(v)) => self.run = Some(*v),
            ("run", FieldVal::Flag) => self.run = Some(true),
            ("start", FieldVal::Bool(v)) => self.start = Some(*v),
            ("start", FieldVal::Flag) => self.start = Some(true),
            ("stop", FieldVal::Bool(v)) => self.stop = Some(*v),
            ("stop", FieldVal::Flag) => self.stop = Some(true),
            ("service", FieldVal::Bool(v)) => self.service = Some(*v),
            ("service", FieldVal::Flag) => self.service = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

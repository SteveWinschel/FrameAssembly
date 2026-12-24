//! IBM WebSphere MQ (`mq`) Abstract Syntax Tree definitions.
//!
//! Standard: IBM MQ Transmission Segment Header (TSH, TCP 1414). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IBM WebSphere MQ (`mq`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MqSpec<'a> {
    /// Segment struct ID ('TSH ', 'TSHC', 'TSHM') (`structid`, range/enum: `4 bytes`).
    pub structid: Option<&'a str>,
    /// Byte order (1=BE, 2=LE) (`byteorder`, range/enum: `1..2`).
    pub byteorder: Option<u8>,
    /// TSH segment type (1=INITIAL_DATA, 8=UID_FLOW, 9=HEARTBEAT, 10=REQUEST_MSGS) (`segtype`, range/enum: `0..255`).
    pub segtype: Option<u8>,
    /// Control flags byte 1 (`cflags1`, range/enum: `0..255`).
    pub cflags1: Option<u8>,
    /// Control flags byte 2 (`cflags2`, range/enum: `0..255`).
    pub cflags2: Option<u8>,
    /// Logical Unit of Work ID (`luwid`, range/enum: `8 bytes`).
    pub luwid: Option<Vec<u8>>,
    /// MQ encoding value (`encoding`, range/enum: `0..4294967295`).
    pub encoding: Option<u32>,
    /// Coded Character Set Identifier (`ccsid`, range/enum: `-32768..32767`).
    pub ccsid: Option<i16>,
    /// Conversation ID (TSHM) (`convid`, range/enum: `0..4294967295`).
    pub convid: Option<u32>,
    /// Request ID (TSHM) (`reqid`, range/enum: `0..4294967295`).
    pub reqid: Option<u32>,
}

impl<'a> MqSpec<'a> {
    /// Applies a single parsed `mq` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("structid", FieldVal::Str(v)) => self.structid = Some(*v),
            ("byteorder", FieldVal::U64(v)) => {
                self.byteorder = Some(u8::try_from(*v).map_err(|_| "byteorder out of range")?);
            }
            ("segtype", FieldVal::U64(v)) => {
                self.segtype = Some(u8::try_from(*v).map_err(|_| "segtype out of range")?);
            }
            ("cflags1", FieldVal::U64(v)) => {
                self.cflags1 = Some(u8::try_from(*v).map_err(|_| "cflags1 out of range")?);
            }
            ("cflags2", FieldVal::U64(v)) => {
                self.cflags2 = Some(u8::try_from(*v).map_err(|_| "cflags2 out of range")?);
            }
            ("luwid", FieldVal::Bytes(v)) => self.luwid = Some(v.clone()),
            ("encoding", FieldVal::U64(v)) => {
                self.encoding = Some(u32::try_from(*v).map_err(|_| "encoding out of range")?);
            }
            ("ccsid", FieldVal::I64(v)) => {
                self.ccsid = Some(i16::try_from(*v).map_err(|_| "ccsid out of range")?);
            }
            ("convid", FieldVal::U64(v)) => {
                self.convid = Some(u32::try_from(*v).map_err(|_| "convid out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u32::try_from(*v).map_err(|_| "reqid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

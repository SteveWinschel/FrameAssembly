//! Dearborn Group Gryphon Protocol (`gryphon`) Abstract Syntax Tree definitions.
//!
//! Standard: DG Technologies Gryphon Communication Protocol (TCP 7000). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Dearborn Group Gryphon Protocol (`gryphon`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GryphonSpec {
    /// Source unit ('1'=Card, '2'=Server, 'gryphon.src'). (`srcunit`, range/enum: `0..=255`).
    pub srcunit: Option<u8>,
    /// Source channel ('gryphon.srcchan'). (`srcchan`, range/enum: `0..=255`).
    pub srcchan: Option<u8>,
    /// Destination unit ('2'=Server, 'gryphon.dest'). (`dstunit`, range/enum: `0..=255`).
    pub dstunit: Option<u8>,
    /// Destination channel/client ID ('gryphon.destchanclient'). (`dstchan`, range/enum: `0..=255`).
    pub dstchan: Option<u8>,
    /// Frame type ('1'=CmdReq, '2'=CmdRsp, '3'=Event, '4'=Data, 'gryphon.type'). (`frametype`, range/enum: `1..=4`).
    pub frametype: Option<u8>,
    /// Header reserved byte ('gryphon.reserved'). (`reserved`, range/enum: `0..=255`).
    pub reserved: Option<u8>,
    /// Command code ('1'=Initialize, '2'=GetStatus, '3'=GetConfig, 'gryphon.command'). (`command`, range/enum: `0..=255`).
    pub command: Option<u8>,
    /// Command/data context ID ('gryphon.cmd.context'). (`context`, range/enum: `0..=255`).
    pub context: Option<u8>,
    /// Response status code ('gryphon.status'). (`status`, range/enum: `0..=0xffffffff`).
    pub status: Option<u32>,
    /// Data frame priority ('gryphon.data.priority'). (`priority`, range/enum: `0..=255`).
    pub priority: Option<u8>,
    /// Trailing body bytes after command/context ('gryphon.data'). (`body`, range/enum: `bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> GryphonSpec {
    /// Applies a single parsed `gryphon` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("srcunit", FieldVal::U64(v)) => {
                self.srcunit = Some(u8::try_from(*v).map_err(|_| "srcunit out of range")?)
            }
            ("srcchan", FieldVal::U64(v)) => {
                self.srcchan = Some(u8::try_from(*v).map_err(|_| "srcchan out of range")?)
            }
            ("dstunit", FieldVal::U64(v)) => {
                self.dstunit = Some(u8::try_from(*v).map_err(|_| "dstunit out of range")?)
            }
            ("dstchan", FieldVal::U64(v)) => {
                self.dstchan = Some(u8::try_from(*v).map_err(|_| "dstchan out of range")?)
            }
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u8::try_from(*v).map_err(|_| "frametype out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?)
            }
            ("context", FieldVal::U64(v)) => {
                self.context = Some(u8::try_from(*v).map_err(|_| "context out of range")?)
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

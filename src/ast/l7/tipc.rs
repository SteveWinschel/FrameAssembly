//! Transparent Inter Process Communication (TIPC) (`tipc`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux TIPC v2 Protocol Specification (UDP 6118 & EtherType 0x88CA). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Transparent Inter Process Communication (TIPC) (`tipc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TipcSpec {
    /// 3-bit TIPC version (default 2) (`tipcver`, range/enum: `1..=2`).
    pub tipcver: Option<u8>,
    /// 4-bit TIPC message user (0=DATA_LOW, 1=DATA_NORMAL, 10=LINK_PROTOCOL, 13=NAME_DISTRIBUTOR, 14=NEIGHBOUR_DISCOVERY) (`user`, range/enum: `0..=15`).
    pub user: Option<u8>,
    /// 4-bit header size in 32-bit words (default 6 = 24B) (`hdrsize`, range/enum: `6..=15`).
    pub hdrsize: Option<u8>,
    /// Non-sequential packet bit (`nonseq`, range/enum: `true|false`).
    pub nonseq: Option<bool>,
    /// 17-bit total message size (auto-computed if omitted) (`msgsz`, range/enum: `24..=66000`).
    pub msgsz: Option<u32>,
    /// Word 1 acked sequence number (`ackseq`, range/enum: `0..=65535`).
    pub ackseq: Option<u16>,
    /// Word 2 sequence number (`linkseq`, range/enum: `0..=65535`).
    pub linkseq: Option<u16>,
    /// Word 3 previous node address (Z.C.N) (`prevnode`, range/enum: `0..=4294967295`).
    pub prevnode: Option<u32>,
    /// Word 4 originating port reference (`origport`, range/enum: `0..=4294967295`).
    pub origport: Option<u32>,
    /// Word 5 destination node/port reference (`destport`, range/enum: `0..=4294967295`).
    pub destport: Option<u32>,
    /// Optional payload bytes after 24-byte header (`bodyhex`, range/enum: `0..1200 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
    /// Transmit directly over EtherType 0x88CA instead of UDP 6118 (`l2only`, range/enum: `true|false`).
    pub l2only: Option<bool>,
}

impl<'a> TipcSpec {
    /// Applies a single parsed `tipc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tipcver", FieldVal::U64(v)) => {
                self.tipcver = Some(u8::try_from(*v).map_err(|_| "tipcver out of range")?)
            }
            ("user", FieldVal::U64(v)) => {
                self.user = Some(u8::try_from(*v).map_err(|_| "user out of range")?)
            }
            ("hdrsize", FieldVal::U64(v)) => {
                self.hdrsize = Some(u8::try_from(*v).map_err(|_| "hdrsize out of range")?)
            }
            ("nonseq", FieldVal::Bool(v)) => self.nonseq = Some(*v),
            ("nonseq", FieldVal::Flag) => self.nonseq = Some(true),
            ("msgsz", FieldVal::U64(v)) => {
                self.msgsz = Some(u32::try_from(*v).map_err(|_| "msgsz out of range")?)
            }
            ("ackseq", FieldVal::U64(v)) => {
                self.ackseq = Some(u16::try_from(*v).map_err(|_| "ackseq out of range")?)
            }
            ("linkseq", FieldVal::U64(v)) => {
                self.linkseq = Some(u16::try_from(*v).map_err(|_| "linkseq out of range")?)
            }
            ("prevnode", FieldVal::U64(v)) => {
                self.prevnode = Some(u32::try_from(*v).map_err(|_| "prevnode out of range")?)
            }
            ("origport", FieldVal::U64(v)) => {
                self.origport = Some(u32::try_from(*v).map_err(|_| "origport out of range")?)
            }
            ("destport", FieldVal::U64(v)) => {
                self.destport = Some(u32::try_from(*v).map_err(|_| "destport out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            ("l2only", FieldVal::Bool(v)) => self.l2only = Some(*v),
            ("l2only", FieldVal::Flag) => self.l2only = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

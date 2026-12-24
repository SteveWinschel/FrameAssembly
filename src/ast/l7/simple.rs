//! NATO STANAG 5602 SIMPLE (`simple`) Abstract Syntax Tree definitions.
//!
//! Standard: NATO STANAG 5602 (Standard Interface for Multiple Platform Link Evaluation). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// NATO STANAG 5602 SIMPLE (`simple`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimpleSpec {
    /// SIMPLE sync byte 1 ('I') (`sync1`, range/enum: `0x49`).
    pub sync1: Option<u8>,
    /// SIMPLE sync byte 2 ('6') (`sync2`, range/enum: `0x36`).
    pub sync2: Option<u8>,
    /// Little-endian packet length (`length`, range/enum: `14..65535`).
    pub length: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Source node ID (`srcnode`, range/enum: `0..255`).
    pub srcnode: Option<u8>,
    /// Source subnode ID (`srcsubnode`, range/enum: `0..255`).
    pub srcsubnode: Option<u8>,
    /// Destination node ID (`dstnode`, range/enum: `0..255`).
    pub dstnode: Option<u8>,
    /// Destination subnode ID (`dstsubnode`, range/enum: `0..255`).
    pub dstsubnode: Option<u8>,
    /// Packet size field (`pktsize`, range/enum: `0..255`).
    pub pktsize: Option<u8>,
    /// SIMPLE packet type (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Tactical data link payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SimpleSpec {
    /// Applies a single parsed `simple` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sync1", FieldVal::U64(v)) => {
                self.sync1 = Some(u8::try_from(*v).map_err(|_| "sync1 out of range")?);
            }
            ("sync2", FieldVal::U64(v)) => {
                self.sync2 = Some(u8::try_from(*v).map_err(|_| "sync2 out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("srcnode", FieldVal::U64(v)) => {
                self.srcnode = Some(u8::try_from(*v).map_err(|_| "srcnode out of range")?);
            }
            ("srcsubnode", FieldVal::U64(v)) => {
                self.srcsubnode = Some(u8::try_from(*v).map_err(|_| "srcsubnode out of range")?);
            }
            ("dstnode", FieldVal::U64(v)) => {
                self.dstnode = Some(u8::try_from(*v).map_err(|_| "dstnode out of range")?);
            }
            ("dstsubnode", FieldVal::U64(v)) => {
                self.dstsubnode = Some(u8::try_from(*v).map_err(|_| "dstsubnode out of range")?);
            }
            ("pktsize", FieldVal::U64(v)) => {
                self.pktsize = Some(u8::try_from(*v).map_err(|_| "pktsize out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

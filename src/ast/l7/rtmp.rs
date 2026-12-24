//! Real-Time Messaging Protocol (RTMP) (`rtmp`) Abstract Syntax Tree definitions.
//!
//! Standard: Adobe RTMP Specification 1.0. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Real-Time Messaging Protocol (RTMP) (`rtmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtmpSpec<'a> {
    /// 2-bit chunk header format (0=Type 0 full 11B header) (`fmt`, range/enum: `0..=3`).
    pub fmt: Option<u8>,
    /// 6-bit chunk stream ID (2=protocol control) (`csid`, range/enum: `2..=63`).
    pub csid: Option<u8>,
    /// 24-bit chunk timestamp (`timestamp`, range/enum: `0..=16777215`).
    pub timestamp: Option<u32>,
    /// RTMP message type ID (0x01 Set Chunk Size) (`msgtype`, range/enum: `setchunksize|abort|ack|userctrl|winacksize|setpeerbw|audio|video|amf0data|amf0cmd|u8`).
    pub msgtype: Option<&'a str>,
    /// Little-endian 32-bit message stream ID (`streamid`, range/enum: `0..=4294967295`).
    pub streamid: Option<u32>,
    /// Chunk size value when msgtype=setchunksize (`chunksize`, range/enum: `1..=16777215`).
    pub chunksize: Option<u32>,
    /// Window Acknowledgement Size payload (`winacksize`, range/enum: `0..=4294967295`).
    pub winacksize: Option<u32>,
    /// Set Peer Bandwidth limit type (0=Hard, 1=Soft, 2=Dynamic) (`limittype`, range/enum: `0..=2`).
    pub limittype: Option<u8>,
    /// Acknowledgement sequence number (`seqno`, range/enum: `0..=4294967295`).
    pub seqno: Option<u32>,
    /// Custom chunk payload bytes (audio/video/AMF) (`data`, range/enum: `0..=1400 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RtmpSpec<'a> {
    /// Applies a single parsed `rtmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("fmt", FieldVal::U64(v)) => {
                self.fmt = Some(u8::try_from(*v).map_err(|_| "fmt out of range")?)
            }
            ("csid", FieldVal::U64(v)) => {
                self.csid = Some(u8::try_from(*v).map_err(|_| "csid out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u32::try_from(*v).map_err(|_| "streamid out of range")?)
            }
            ("chunksize", FieldVal::U64(v)) => {
                self.chunksize = Some(u32::try_from(*v).map_err(|_| "chunksize out of range")?)
            }
            ("winacksize", FieldVal::U64(v)) => {
                self.winacksize = Some(u32::try_from(*v).map_err(|_| "winacksize out of range")?)
            }
            ("limittype", FieldVal::U64(v)) => {
                self.limittype = Some(u8::try_from(*v).map_err(|_| "limittype out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

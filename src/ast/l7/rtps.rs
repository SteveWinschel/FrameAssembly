//! OMG Data Distribution Service Real-Time Publish-Subscribe (`rtps`, UDP `7400`) Layer 7 AST definitions.
//!
//! This module defines [`RtpsSpec`], the abstract syntax tree (AST) representation for
//! synthesizing OMG DDSI-RTPS v2.3 wire packets over UDP port `7400` (and universal L4 carriers).
//! Every field in [`RtpsSpec`] is optional so bare `rtps` emits a valid RTPS v2.3 `DATA` message
//! carrying the 20-byte `RTPS` header (`version = 2.3`, `vendorId = 01.0F`, 12-byte `guidPrefix`)
//! and a little-endian `DATA` (`0x15`) submessage with CDR_LE serialized payload, while explicit
//! submessage kinds (`heartbeat`, `acknack`, `gap`, `infots`, `infodst`), `guidprefix`, `readerid`,
//! `writerid`, and 64-bit `seqnum` customize every RTPS submessage deterministically.
//!
//! Canonical `.frasm` syntax:
//! `a -> b rtps [data|heartbeat|acknack|gap|infots|infodst] [guidprefix <hex>] [readerid <u32>] [writerid <u32>] [seqnum <u64>]`

use alloc::vec::Vec;

/// OMG DDSI-RTPS v2.3 (`rtps`, UDP `7400`) wire protocol specification.
///
/// Syntax mapping: `rtps [data|heartbeat|acknack|gap|infots|infodst] [guidprefix <hex>] [readerid <u32>] [writerid <u32>] [seqnum <u64>]`
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[doc(alias = "rtps")]
#[doc(alias = "dds")]
#[doc(alias = "7400")]
#[doc(alias = "data")]
#[doc(alias = "heartbeat")]
#[doc(alias = "acknack")]
#[doc(alias = "gap")]
#[doc(alias = "infots")]
#[doc(alias = "infodst")]
#[doc(alias = "guidprefix")]
#[doc(alias = "readerid")]
#[doc(alias = "writerid")]
#[doc(alias = "seqnum")]
pub struct RtpsSpec<'a> {
    /// RTPS submessage selector (`"data"`, `"heartbeat"`, `"acknack"`, `"gap"`, `"infots"`, or `"infodst"`).
    pub msg_type: Option<&'a str>,
    /// 12-byte RTPS GUID prefix (`guidprefix <hex>`).
    pub guid_prefix: Option<Vec<u8>>,
    /// 32-bit RTPS reader EntityId (`readerid <u32>`, default `0x0000_0104`).
    pub reader_id: Option<u32>,
    /// 32-bit RTPS writer EntityId (`writerid <u32>`, default `0x0000_0103`).
    pub writer_id: Option<u32>,
    /// 64-bit RTPS sequence number (`seqnum <u64>`, default `1`).
    pub seq_num: Option<u64>,
}

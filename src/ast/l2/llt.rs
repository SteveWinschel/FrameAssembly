//! Veritas Low Latency Transport (LLT) (`llt`) Abstract Syntax Tree definitions.
//!
//! Standard: Veritas Cluster Server LLT Wire Format (0xCAFE). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Veritas Low Latency Transport (LLT) (`llt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LltSpec {
    /// LLT header version byte (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// LLT flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Message type (1=Heartbeat, ...) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Cluster ID (`clusterid`, range/enum: `0..65535`).
    pub clusterid: Option<u16>,
    /// Source node ID (`nodeid`, range/enum: `0..63`).
    pub nodeid: Option<u8>,
    /// Destination node ID (`dstnode`, range/enum: `0..63`).
    pub dstnode: Option<u8>,
    /// LLT link ID (`linkid`, range/enum: `0..15`).
    pub linkid: Option<u8>,
    /// Message sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Acknowledgment sequence number (`ackseq`, range/enum: `0..4294967295`).
    pub ackseq: Option<u32>,
    /// LLT service port (`port`, range/enum: `0..255`).
    pub port: Option<u8>,
}

impl<'a> LltSpec {
    /// Applies a single parsed `llt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("clusterid", FieldVal::U64(v)) => {
                self.clusterid = Some(u16::try_from(*v).map_err(|_| "clusterid out of range")?)
            }
            ("nodeid", FieldVal::U64(v)) => {
                self.nodeid = Some(u8::try_from(*v).map_err(|_| "nodeid out of range")?)
            }
            ("dstnode", FieldVal::U64(v)) => {
                self.dstnode = Some(u8::try_from(*v).map_err(|_| "dstnode out of range")?)
            }
            ("linkid", FieldVal::U64(v)) => {
                self.linkid = Some(u8::try_from(*v).map_err(|_| "linkid out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("ackseq", FieldVal::U64(v)) => {
                self.ackseq = Some(u32::try_from(*v).map_err(|_| "ackseq out of range")?)
            }
            ("port", FieldVal::U64(v)) => {
                self.port = Some(u8::try_from(*v).map_err(|_| "port out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

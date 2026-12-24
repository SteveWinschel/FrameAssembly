//! Elasticsearch Binary Transport (`elasticsearch`) Abstract Syntax Tree definitions.
//!
//! Standard: Elasticsearch Transport Protocol v6+ (TCP 9300). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Elasticsearch Binary Transport (`elasticsearch`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElasticsearchSpec<'a> {
    /// 64-bit request ID ('elasticsearch.header.request_id'). (`reqid`, range/enum: `0..=0xffffffffffffffff`).
    pub reqid: Option<u64>,
    /// Status flags byte ('elasticsearch.header.status_flags'). (`statusflags`, range/enum: `0..=255`).
    pub statusflags: Option<u8>,
    /// Set message type response bit. (`isresponse`, range/enum: `bool`).
    pub isresponse: Option<bool>,
    /// Set error status flag bit. (`iserror`, range/enum: `bool`).
    pub iserror: Option<bool>,
    /// Encoded ES version ('6030000'=6.3.0, 'elasticsearch.version'). (`version`, range/enum: `0..=0xffffffff`).
    pub version: Option<u32>,
    /// Context headers byte length ('elasticsearch.attributes.length'). (`hdrlen`, range/enum: `0..=65535`).
    pub hdrlen: Option<u32>,
    /// Cluster name ('elasticsearch.cluster_name'). (`clustername`, range/enum: `string`).
    pub clustername: Option<&'a str>,
    /// Node name ('elasticsearch.node_name'). (`nodename`, range/enum: `string`).
    pub nodename: Option<&'a str>,
    /// Node ID ('elasticsearch.node_id'). (`nodeid`, range/enum: `string`).
    pub nodeid: Option<&'a str>,
    /// Internal transport action string ('elasticsearch.action'). (`action`, range/enum: `string`).
    pub action: Option<&'a str>,
    /// Optional serialized request/response body. (`body`, range/enum: `bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> ElasticsearchSpec<'a> {
    /// Applies a single parsed `elasticsearch` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("reqid", FieldVal::U64(v)) => self.reqid = Some(*v),
            ("statusflags", FieldVal::U64(v)) => {
                self.statusflags = Some(u8::try_from(*v).map_err(|_| "statusflags out of range")?)
            }
            ("isresponse", FieldVal::Bool(v)) => self.isresponse = Some(*v),
            ("isresponse", FieldVal::Flag) => self.isresponse = Some(true),
            ("iserror", FieldVal::Bool(v)) => self.iserror = Some(*v),
            ("iserror", FieldVal::Flag) => self.iserror = Some(true),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u32::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("clustername", FieldVal::Str(v)) => self.clustername = Some(*v),
            ("nodename", FieldVal::Str(v)) => self.nodename = Some(*v),
            ("nodeid", FieldVal::Str(v)) => self.nodeid = Some(*v),
            ("action", FieldVal::Str(v)) => self.action = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

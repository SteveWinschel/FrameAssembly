//! Ceph Messenger v1 Protocol (`ceph`) Abstract Syntax Tree definitions.
//!
//! Standard: Ceph msgr1 Monitor/OSD Wire Protocol (TCP 6789/6800+). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Ceph Messenger v1 Protocol (`ceph`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CephSpec<'a> {
    /// Ceph msgr1 protocol banner (`banner`, range/enum: `9..32B`).
    pub banner: Option<&'a str>,
    /// Frame tag (msg/ack/keepalive/close) (`tag`, range/enum: `0..255`).
    pub tag: Option<u8>,
    /// Entity node ID (`nodeid`, range/enum: `0..18446744073709551615`).
    pub nodeid: Option<u64>,
    /// Entity type (mon/mds/osd/client) (`nodetype`, range/enum: `1..64`).
    pub nodetype: Option<u8>,
    /// Entity nonce (`nonce`, range/enum: `0..4294967295`).
    pub nonce: Option<u32>,
    /// Connection sequence (`connectseq`, range/enum: `0..4294967295`).
    pub connectseq: Option<u32>,
    /// Global sequence (`globalseq`, range/enum: `0..4294967295`).
    pub globalseq: Option<u32>,
    /// Negotiated feature bitmask (`features`, range/enum: `0..18446744073709551615`).
    pub features: Option<u64>,
    /// Client/peer host type (`hosttype`, range/enum: `0..4294967295`).
    pub hosttype: Option<u32>,
    /// Server entity_addr_t structure (`serveraddr`, range/enum: `128B`).
    pub serveraddr: Option<Vec<u8>>,
    /// Client entity_addr_t structure (`clientaddr`, range/enum: `128B`).
    pub clientaddr: Option<Vec<u8>>,
}

impl<'a> CephSpec<'a> {
    /// Applies a single parsed `ceph` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("banner", FieldVal::Str(v)) => self.banner = Some(*v),
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u8::try_from(*v).map_err(|_| "tag out of range")?);
            }
            ("nodeid", FieldVal::U64(v)) => self.nodeid = Some(*v),
            ("nodetype", FieldVal::U64(v)) => {
                self.nodetype = Some(u8::try_from(*v).map_err(|_| "nodetype out of range")?);
            }
            ("nonce", FieldVal::U64(v)) => {
                self.nonce = Some(u32::try_from(*v).map_err(|_| "nonce out of range")?);
            }
            ("connectseq", FieldVal::U64(v)) => {
                self.connectseq = Some(u32::try_from(*v).map_err(|_| "connectseq out of range")?);
            }
            ("globalseq", FieldVal::U64(v)) => {
                self.globalseq = Some(u32::try_from(*v).map_err(|_| "globalseq out of range")?);
            }
            ("features", FieldVal::U64(v)) => self.features = Some(*v),
            ("hosttype", FieldVal::U64(v)) => {
                self.hosttype = Some(u32::try_from(*v).map_err(|_| "hosttype out of range")?);
            }
            ("serveraddr", FieldVal::Bytes(v)) => self.serveraddr = Some(v.clone()),
            ("clientaddr", FieldVal::Bytes(v)) => self.clientaddr = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

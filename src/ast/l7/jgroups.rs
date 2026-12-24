//! JGroups Cluster Messaging Protocol (`jgroups`) Abstract Syntax Tree definitions.
//!
//! Standard: JGroups Wire Format Spec (<http://www.jgroups.org/manual5/index.html>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// JGroups Cluster Messaging Protocol (`jgroups`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JgroupsSpec<'a> {
    /// JGroups encoded version (major<<12 | minor<<6 | micro) (`jgver`, range/enum: `0x0200..=0x0999`).
    pub jgver: Option<u16>,
    /// Message batch/OOB/multicast flags (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// Number of messages in batch (`msgcount`, range/enum: `1..=65535`).
    pub msgcount: Option<u16>,
    /// Protocol header ID (`hdrid`, range/enum: `0..=65535`).
    pub hdrid: Option<u16>,
    /// Sender 128-bit UUID (`srcuuid`, range/enum: `16 bytes`).
    pub srcuuid: Option<Vec<u8>>,
    /// Cluster name (`cluster`, range/enum: `0..64 bytes`).
    pub cluster: Option<&'a str>,
    /// Serialized JGroups payload (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> JgroupsSpec<'a> {
    /// Applies a single parsed `jgroups` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("jgver", FieldVal::U64(v)) => {
                self.jgver = Some(u16::try_from(*v).map_err(|_| "jgver out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("msgcount", FieldVal::U64(v)) => {
                self.msgcount = Some(u16::try_from(*v).map_err(|_| "msgcount out of range")?);
            }
            ("hdrid", FieldVal::U64(v)) => {
                self.hdrid = Some(u16::try_from(*v).map_err(|_| "hdrid out of range")?);
            }
            ("srcuuid", FieldVal::Bytes(v)) => self.srcuuid = Some(v.clone()),
            ("cluster", FieldVal::Str(v)) => self.cluster = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

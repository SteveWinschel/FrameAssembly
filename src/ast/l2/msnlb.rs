//! Microsoft Network Load Balancing (NLB) Heartbeat (`msnlb`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft NLB Cluster Heartbeat. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Microsoft Network Load Balancing (NLB) Heartbeat (`msnlb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsnlbSpec<'a> {
    /// LE signature (default 0xC0DE01BF) (`signature`, range/enum: `0..=4294967295`).
    pub signature: Option<u32>,
    /// NLB version (0.2 = 2) (`version`, range/enum: `1..=255`).
    pub version: Option<u32>,
    /// Unique host ID in cluster (`hostid`, range/enum: `1..=32`).
    pub hostid: Option<u32>,
    /// Cluster virtual IPv4 address (`clusterip`, range/enum: `IPv4`).
    pub clusterip: Option<&'a str>,
    /// Dedicated host IPv4 address (`hostip`, range/enum: `IPv4`).
    pub hostip: Option<&'a str>,
    /// My host ID (`myhostid`, range/enum: `0..=32`).
    pub myhostid: Option<u16>,
    /// Default host ID (`defaulthostid`, range/enum: `0..=32`).
    pub defaulthostid: Option<u16>,
    /// Cluster convergence state (`convstate`, range/enum: `0..=65535`).
    pub convstate: Option<u16>,
    /// Number of configured port rules (`portrules`, range/enum: `0..=32`).
    pub portrules: Option<u16>,
    /// Unique host code (`hostcode`, range/enum: `0..=4294967295`).
    pub hostcode: Option<u32>,
}

impl<'a> MsnlbSpec<'a> {
    /// Applies a single parsed `msnlb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("signature", FieldVal::U64(v)) => {
                self.signature = Some(u32::try_from(*v).map_err(|_| "signature out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("hostid", FieldVal::U64(v)) => {
                self.hostid = Some(u32::try_from(*v).map_err(|_| "hostid out of range")?)
            }
            ("clusterip", FieldVal::Str(v)) => self.clusterip = Some(*v),
            ("hostip", FieldVal::Str(v)) => self.hostip = Some(*v),
            ("myhostid", FieldVal::U64(v)) => {
                self.myhostid = Some(u16::try_from(*v).map_err(|_| "myhostid out of range")?)
            }
            ("defaulthostid", FieldVal::U64(v)) => {
                self.defaulthostid =
                    Some(u16::try_from(*v).map_err(|_| "defaulthostid out of range")?)
            }
            ("convstate", FieldVal::U64(v)) => {
                self.convstate = Some(u16::try_from(*v).map_err(|_| "convstate out of range")?)
            }
            ("portrules", FieldVal::U64(v)) => {
                self.portrules = Some(u16::try_from(*v).map_err(|_| "portrules out of range")?)
            }
            ("hostcode", FieldVal::U64(v)) => {
                self.hostcode = Some(u32::try_from(*v).map_err(|_| "hostcode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

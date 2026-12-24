//! HashiCorp Serf / Consul SWIM Gossip (`serf`) Abstract Syntax Tree definitions.
//!
//! Standard: HashiCorp Serf / Memberlist Wire Spec (<https://github.com/hashicorp/memberlist/blob/master/net.go>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// HashiCorp Serf / Consul SWIM Gossip (`serf`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SerfSpec<'a> {
    /// Memberlist msg type (0=ping, 1=indirect, 2=ackResp, 6=compound, 8=user) (`msgtype`, range/enum: `0..=12`).
    pub msgtype: Option<u8>,
    /// SWIM sequence number (`seqno`, range/enum: `0..2^32-1`).
    pub seqno: Option<u32>,
    /// Source node name (`node`, range/enum: `1..128 bytes`).
    pub node: Option<&'a str>,
    /// Lamport incarnation counter (`incarnation`, range/enum: `0..2^32-1`).
    pub incarnation: Option<u32>,
    /// Advertised gossip port (`portnum`, range/enum: `1..=65535`).
    pub portnum: Option<u16>,
    /// Raw MessagePack body override (`raw`, range/enum: `0..4096 bytes`).
    pub raw: Option<Vec<u8>>,
}

impl<'a> SerfSpec<'a> {
    /// Applies a single parsed `serf` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("node", FieldVal::Str(v)) => self.node = Some(*v),
            ("incarnation", FieldVal::U64(v)) => {
                self.incarnation = Some(u32::try_from(*v).map_err(|_| "incarnation out of range")?);
            }
            ("portnum", FieldVal::U64(v)) => {
                self.portnum = Some(u16::try_from(*v).map_err(|_| "portnum out of range")?);
            }
            ("raw", FieldVal::Bytes(v)) => self.raw = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

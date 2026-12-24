//! ScyllaDB Internal Seastar RPC (`scylla`) Abstract Syntax Tree definitions.
//!
//! Standard: ScyllaDB Seastar RPC Wire Format (Wireshark packet-scylla.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ScyllaDB Internal Seastar RPC (`scylla`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScyllaSpec {
    /// Scylla RPC verb ID (`verb`, range/enum: `0..4294967295`).
    pub verb: Option<u32>,
    /// RPC message identifier (`msgid`, range/enum: `0..u64max`).
    pub msgid: Option<u64>,
    /// Request timeout (`timeout`, range/enum: `0..4294967295`).
    pub timeout: Option<u32>,
    /// RPC payload size (`length`, range/enum: `0..65535`).
    pub length: Option<u32>,
    /// Serialized RPC body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ScyllaSpec {
    /// Applies a single parsed `scylla` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("verb", FieldVal::U64(v)) => {
                self.verb = Some(u32::try_from(*v).map_err(|_| "verb out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => self.msgid = Some(*v),
            ("timeout", FieldVal::U64(v)) => {
                self.timeout = Some(u32::try_from(*v).map_err(|_| "timeout out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

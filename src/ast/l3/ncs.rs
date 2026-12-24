//! Novell Cluster Services (`ncs`) Abstract Syntax Tree definitions.
//!
//! Standard: Novell Cluster Services Heartbeat (Wireshark packet-ncs.c, IP 224). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Novell Cluster Services (`ncs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NcsSpec {
    /// NCS heartbeat payload bytes (`rawbody`, range/enum: `bytes`).
    pub rawbody: Option<Vec<u8>>,
}

impl<'a> NcsSpec {
    /// Applies a single parsed `ncs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rawbody", FieldVal::Bytes(v)) => self.rawbody = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

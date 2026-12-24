//! B.A.T.M.A.N. Layer 3 Gateway Tunnel (`batgw`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 GW Tunnel (UDP 4306). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// B.A.T.M.A.N. Layer 3 Gateway Tunnel (`batgw`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatgwSpec {
    /// Gateway message type (1=DATA) (`gwtype`, range/enum: `0..255`).
    pub gwtype: Option<u8>,
    /// Encapsulated IPv4 packet (`innerip`, range/enum: `20..1460B`).
    pub innerip: Option<Vec<u8>>,
}

impl<'a> BatgwSpec {
    /// Applies a single parsed `batgw` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("gwtype", FieldVal::U64(v)) => {
                self.gwtype = Some(u8::try_from(*v).map_err(|_| "gwtype out of range")?);
            }
            ("innerip", FieldVal::Bytes(v)) => self.innerip = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

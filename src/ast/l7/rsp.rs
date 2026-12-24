//! RMCP Security-Extensions Protocol (RSP) (`rsp`) Abstract Syntax Tree definitions.
//!
//! Standard: DMTF Alert Standard Format (ASF) 2.0 RSP (UDP 664, Wireshark packet-rmcp.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RMCP Security-Extensions Protocol (RSP) (`rsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RspSpec {
    /// RSP security session ID (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// RSP anti-replay sequence number (`sequence`, range/enum: `0..4294967295`).
    pub sequence: Option<u32>,
    /// Protected RMCP payload/ICV bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RspSpec {
    /// Applies a single parsed `rsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("sequence", FieldVal::U64(v)) => {
                self.sequence = Some(u32::try_from(*v).map_err(|_| "sequence out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

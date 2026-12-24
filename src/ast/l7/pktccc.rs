//! PacketCable Call Content Connection (pkt_ccc) (`pktccc`) Abstract Syntax Tree definitions.
//!
//! Standard: PacketCable 1.5 Electronic Surveillance CCC (PKT-SP-ESP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PacketCable Call Content Connection (pkt_ccc) (`pktccc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PktcccSpec {
    /// Call Content Connection ID (`cccid`, range/enum: `0..4294967295`).
    pub cccid: Option<u32>,
    /// PacketCable CCC timestamp (`ts`, range/enum: `0..4294967295`).
    pub ts: Option<u32>,
    /// Intercepted RTP/media bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PktcccSpec {
    /// Applies a single parsed `pktccc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cccid", FieldVal::U64(v)) => {
                self.cccid = Some(u32::try_from(*v).map_err(|_| "cccid out of range")?);
            }
            ("ts", FieldVal::U64(v)) => {
                self.ts = Some(u32::try_from(*v).map_err(|_| "ts out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

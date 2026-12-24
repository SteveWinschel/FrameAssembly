//! PacketCable Lawful Intercept (PCLI) (`pcli`) Abstract Syntax Tree definitions.
//!
//! Standard: PacketCable 1.5/2.0 Electronic Surveillance (PKT-SP-ESP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PacketCable Lawful Intercept (PCLI) (`pcli`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PcliSpec {
    /// Call Content Connection Identifier (`cccid`, range/enum: `0..4294967295`).
    pub cccid: Option<u32>,
    /// Intercepted IP packet (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PcliSpec {
    /// Applies a single parsed `pcli` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cccid", FieldVal::U64(v)) => {
                self.cccid = Some(u32::try_from(*v).map_err(|_| "cccid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

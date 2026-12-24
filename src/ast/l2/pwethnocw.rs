//! MPLS PW Ethernet No Control Word (RFC 4448) (`pwethnocw`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4448 (MPLS 0x8847 raw inner Ethernet). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MPLS PW Ethernet No Control Word (RFC 4448) (`pwethnocw`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PwethnocwSpec {
    /// 20-bit PW MPLS label (`label`, range/enum: `16..1048575`).
    pub label: Option<u32>,
    /// Inner Ethernet II frame bytes (`innerframe`, range/enum: `bytes`).
    pub innerframe: Option<Vec<u8>>,
}

impl<'a> PwethnocwSpec {
    /// Applies a single parsed `pwethnocw` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("label", FieldVal::U64(v)) => {
                self.label = Some(u32::try_from(*v).map_err(|_| "label out of range")?);
            }
            ("innerframe", FieldVal::Bytes(v)) => self.innerframe = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

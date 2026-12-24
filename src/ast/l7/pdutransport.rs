//! AUTOSAR PDU Transport (`pdutransport`) Abstract Syntax Tree definitions.
//!
//! Standard: AUTOSAR Specification of Socket Adaptor / PDU Transport. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AUTOSAR PDU Transport (`pdutransport`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PdutransportSpec {
    /// AUTOSAR PDU identifier (`pduid`, range/enum: `0..4294967295`).
    pub pduid: Option<u32>,
    /// PDU payload length (`length`, range/enum: `0..65535`).
    pub length: Option<u32>,
    /// AUTOSAR PDU bytes (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PdutransportSpec {
    /// Applies a single parsed `pdutransport` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pduid", FieldVal::U64(v)) => {
                self.pduid = Some(u32::try_from(*v).map_err(|_| "pduid out of range")?);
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

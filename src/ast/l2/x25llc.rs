//! X.25 over IEEE 802.2 LLC (SAP 0x7E) (`x25llc`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO 8208 / X.25 over LLC (DSAP/SSAP 0x7E). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// X.25 over IEEE 802.2 LLC (SAP 0x7E) (`x25llc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct X25llcSpec {
    /// General Format Identifier nibble (`gfi`, range/enum: `0..15`).
    pub gfi: Option<u8>,
    /// 12-bit Logical Channel Number (`lcn`, range/enum: `0..4095`).
    pub lcn: Option<u16>,
    /// X.25 packet type (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// X.25 packet payload (`x25data`, range/enum: `bytes`).
    pub x25data: Option<Vec<u8>>,
}

impl<'a> X25llcSpec {
    /// Applies a single parsed `x25llc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("gfi", FieldVal::U64(v)) => {
                self.gfi = Some(u8::try_from(*v).map_err(|_| "gfi out of range")?);
            }
            ("lcn", FieldVal::U64(v)) => {
                self.lcn = Some(u16::try_from(*v).map_err(|_| "lcn out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("x25data", FieldVal::Bytes(v)) => self.x25data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

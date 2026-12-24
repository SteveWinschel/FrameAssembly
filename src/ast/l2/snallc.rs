//! IBM SNA over IEEE 802.2 LLC (SAP 0x04) (`snallc`) Abstract Syntax Tree definitions.
//!
//! Standard: IBM SNA / IEEE 802.2 (DSAP/SSAP 0x04). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IBM SNA over IEEE 802.2 LLC (SAP 0x04) (`snallc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnallcSpec {
    /// SNA LLC DSAP (`dsap`, range/enum: `4,8,12,64,200`).
    pub dsap: Option<u8>,
    /// SNA LLC SSAP (`ssap`, range/enum: `4,8,12,64,200`).
    pub ssap: Option<u8>,
    /// LLC control byte (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// SNA TH/RH/RU payload bytes (`snadata`, range/enum: `bytes`).
    pub snadata: Option<Vec<u8>>,
}

impl<'a> SnallcSpec {
    /// Applies a single parsed `snallc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dsap", FieldVal::U64(v)) => {
                self.dsap = Some(u8::try_from(*v).map_err(|_| "dsap out of range")?);
            }
            ("ssap", FieldVal::U64(v)) => {
                self.ssap = Some(u8::try_from(*v).map_err(|_| "ssap out of range")?);
            }
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("snadata", FieldVal::Bytes(v)) => self.snadata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

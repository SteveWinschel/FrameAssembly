//! CableLabs Layer-3 Protocol (CL3, 0xB4E3) (`cl3`) Abstract Syntax Tree definitions.
//!
//! Standard: CableLabs Dual-Channel Wi-Fi CL3 (EtherType 0xB4E3). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// CableLabs Layer-3 Protocol (CL3, 0xB4E3) (`cl3`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cl3Spec {
    /// CL3 version nibble (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// CL3 message/control byte (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// CL3 payload (`cl3data`, range/enum: `bytes`).
    pub cl3data: Option<Vec<u8>>,
}

impl<'a> Cl3Spec {
    /// Applies a single parsed `cl3` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("cl3data", FieldVal::Bytes(v)) => self.cl3data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

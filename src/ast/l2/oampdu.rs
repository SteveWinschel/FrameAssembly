//! IEEE 802.3ah Ethernet OAM PDU (`oampdu`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.3ah Clause 57 (Slow Protocols subtype 0x03). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.3ah Ethernet OAM PDU (`oampdu`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OampduSpec {
    /// OAM flags (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// OAM PDU code (0=Information) (`code`, range/enum: `0..255`).
    pub code: Option<u8>,
}

impl<'a> OampduSpec {
    /// Applies a single parsed `oampdu` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

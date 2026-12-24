//! QNX6 QNET LWL4 Protocol (0x8204) (`qnet`) Abstract Syntax Tree definitions.
//!
//! Standard: QNX Neutrino QNET Ethernet LWL4 (EtherType 0x8204). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// QNX6 QNET LWL4 Protocol (0x8204) (`qnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QnetSpec {
    /// LWL4 version byte (`ver`, range/enum: `0..255`).
    pub ver: Option<u8>,
    /// LWL4 flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// LWL4 payload bytes (`lwl4data`, range/enum: `bytes`).
    pub lwl4data: Option<Vec<u8>>,
}

impl<'a> QnetSpec {
    /// Applies a single parsed `qnet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("lwl4data", FieldVal::Bytes(v)) => self.lwl4data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

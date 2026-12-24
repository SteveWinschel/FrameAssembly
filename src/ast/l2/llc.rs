//! IEEE 802.2 LLC / SNAP Raw Fallback (`llc`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.2 / ISO/IEC 8802-2 (802.3 length <= 1500 or EtherType 0x8870). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 802.2 LLC / SNAP Raw Fallback (`llc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LlcSpec {
    /// Destination Service Access Point (use 0xaa for SNAP) (`dsap`, range/enum: `0..255`).
    pub dsap: Option<u8>,
    /// Source Service Access Point (use 0xaa for SNAP) (`ssap`, range/enum: `0..255`).
    pub ssap: Option<u8>,
    /// LLC Control byte (0x03=UI) (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// Optional SNAP OUI (when dsap=0xaa, ssap=0xaa) (`oui`, range/enum: `3 bytes`).
    pub oui: Option<Vec<u8>>,
    /// Optional SNAP Protocol ID (when dsap=0xaa, ssap=0xaa) (`pid`, range/enum: `0..65535`).
    pub pid: Option<u16>,
}

impl<'a> LlcSpec {
    /// Applies a single parsed `llc` modifier onto this specification.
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
            ("oui", FieldVal::Bytes(v)) => self.oui = Some(v.clone()),
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u16::try_from(*v).map_err(|_| "pid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

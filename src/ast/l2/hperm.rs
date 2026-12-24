//! HP Encapsulated Remote Mirroring (`hperm`) Abstract Syntax Tree definitions.
//!
//! Standard: HP ProCurve/Aruba Encapsulated Remote Mirroring (UDP 7932). Layer: `L2` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// HP Encapsulated Remote Mirroring (`hperm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HpermSpec {
    /// 802.1p priority bits (`priority`, range/enum: `0..7`).
    pub priority: Option<u8>,
    /// Canonical Format Indicator bit (`cfi`, range/enum: `flag`).
    pub cfi: Option<bool>,
    /// Mirrored 12-bit VLAN ID (`vlanid`, range/enum: `0..4095`).
    pub vlanid: Option<u16>,
    /// Whether inner frame was VLAN-tagged (`tagged`, range/enum: `flag`).
    pub tagged: Option<bool>,
    /// Optional raw inner Ethernet frame override (`innerbytes`, range/enum: `14..1518 bytes`).
    pub innerbytes: Option<Vec<u8>>,
}

impl<'a> HpermSpec {
    /// Applies a single parsed `hperm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?);
            }
            ("cfi", FieldVal::Bool(v)) => self.cfi = Some(*v),
            ("cfi", FieldVal::Flag) => self.cfi = Some(true),
            ("vlanid", FieldVal::U64(v)) => {
                self.vlanid = Some(u16::try_from(*v).map_err(|_| "vlanid out of range")?);
            }
            ("tagged", FieldVal::Bool(v)) => self.tagged = Some(*v),
            ("tagged", FieldVal::Flag) => self.tagged = Some(true),
            ("innerbytes", FieldVal::Bytes(v)) => self.innerbytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

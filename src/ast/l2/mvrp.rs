//! IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol (`mvrp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1ak-2007 / IEEE 802.1Q. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol (`mvrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MvrpSpec {
    /// MRP protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Attribute type (1 = VID) (`attrtype`, range/enum: `1..255`).
    pub attrtype: Option<u8>,
    /// Attribute length in octets (`attrlen`, range/enum: `1..255`).
    pub attrlen: Option<u8>,
    /// LeaveAllEvent value (`leaveall`, range/enum: `0..7`).
    pub leaveall: Option<u8>,
    /// NumberOfValues in vector header (`numvals`, range/enum: `0..8191`).
    pub numvals: Option<u16>,
    /// First VLAN ID value (`firstvid`, range/enum: `0..4095`).
    pub firstvid: Option<u16>,
    /// First three-packed attribute event (0=New..5=Lv) (`event1`, range/enum: `0..5`).
    pub event1: Option<u8>,
    /// Second three-packed attribute event (`event2`, range/enum: `0..5`).
    pub event2: Option<u8>,
    /// Third three-packed attribute event (`event3`, range/enum: `0..5`).
    pub event3: Option<u8>,
    /// Include second MRP message (`multimsg`, range/enum: `bool`).
    pub multimsg: Option<bool>,
    /// Trailing EndMark (0x0000) (`endmark`, range/enum: `0..65535`).
    pub endmark: Option<u16>,
}

impl<'a> MvrpSpec {
    /// Applies a single parsed `mvrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("attrtype", FieldVal::U64(v)) => {
                self.attrtype = Some(u8::try_from(*v).map_err(|_| "attrtype out of range")?)
            }
            ("attrlen", FieldVal::U64(v)) => {
                self.attrlen = Some(u8::try_from(*v).map_err(|_| "attrlen out of range")?)
            }
            ("leaveall", FieldVal::U64(v)) => {
                self.leaveall = Some(u8::try_from(*v).map_err(|_| "leaveall out of range")?)
            }
            ("numvals", FieldVal::U64(v)) => {
                self.numvals = Some(u16::try_from(*v).map_err(|_| "numvals out of range")?)
            }
            ("firstvid", FieldVal::U64(v)) => {
                self.firstvid = Some(u16::try_from(*v).map_err(|_| "firstvid out of range")?)
            }
            ("event1", FieldVal::U64(v)) => {
                self.event1 = Some(u8::try_from(*v).map_err(|_| "event1 out of range")?)
            }
            ("event2", FieldVal::U64(v)) => {
                self.event2 = Some(u8::try_from(*v).map_err(|_| "event2 out of range")?)
            }
            ("event3", FieldVal::U64(v)) => {
                self.event3 = Some(u8::try_from(*v).map_err(|_| "event3 out of range")?)
            }
            ("multimsg", FieldVal::Bool(v)) => self.multimsg = Some(*v),
            ("multimsg", FieldVal::Flag) => self.multimsg = Some(true),
            ("endmark", FieldVal::U64(v)) => {
                self.endmark = Some(u16::try_from(*v).map_err(|_| "endmark out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

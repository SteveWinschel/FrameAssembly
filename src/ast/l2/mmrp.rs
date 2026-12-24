//! IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol (`mmrp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1ak-2007 / IEEE 802.1Q. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol (`mmrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MmrpSpec {
    /// MRP protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Attribute type (1=ServiceReq, 2=MAC) (`attrtype`, range/enum: `1..2`).
    pub attrtype: Option<u8>,
    /// Attribute length (1 or 6) (`attrlen`, range/enum: `1..6`).
    pub attrlen: Option<u8>,
    /// LeaveAllEvent value (`leaveall`, range/enum: `0..7`).
    pub leaveall: Option<u8>,
    /// NumberOfValues in vector header (`numvals`, range/enum: `0..8191`).
    pub numvals: Option<u16>,
    /// Service requirement (0=AllGroups, 1=AllUnreg) (`service`, range/enum: `0..1`).
    pub service: Option<u8>,
    /// First multicast MAC when attrtype=2 (`macaddr`, range/enum: `MAC`).
    pub macaddr: Option<[u8; 6]>,
    /// First three-packed attribute event (`event1`, range/enum: `0..5`).
    pub event1: Option<u8>,
    /// Second three-packed attribute event (`event2`, range/enum: `0..5`).
    pub event2: Option<u8>,
    /// Third three-packed attribute event (`event3`, range/enum: `0..5`).
    pub event3: Option<u8>,
    /// Trailing EndMark (0x0000) (`endmark`, range/enum: `0..65535`).
    pub endmark: Option<u16>,
}

impl<'a> MmrpSpec {
    /// Applies a single parsed `mmrp` modifier onto this specification.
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
            ("service", FieldVal::U64(v)) => {
                self.service = Some(u8::try_from(*v).map_err(|_| "service out of range")?)
            }
            ("macaddr", FieldVal::Mac(v)) => self.macaddr = Some(*v),
            ("event1", FieldVal::U64(v)) => {
                self.event1 = Some(u8::try_from(*v).map_err(|_| "event1 out of range")?)
            }
            ("event2", FieldVal::U64(v)) => {
                self.event2 = Some(u8::try_from(*v).map_err(|_| "event2 out of range")?)
            }
            ("event3", FieldVal::U64(v)) => {
                self.event3 = Some(u8::try_from(*v).map_err(|_| "event3 out of range")?)
            }
            ("endmark", FieldVal::U64(v)) => {
                self.endmark = Some(u16::try_from(*v).map_err(|_| "endmark out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

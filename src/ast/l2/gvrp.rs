//! IEEE 802.1D/802.1Q GARP VLAN Registration Protocol (`gvrp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1D-2004 / IEEE 802.1Q. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.1D/802.1Q GARP VLAN Registration Protocol (`gvrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GvrpSpec {
    /// GARP Protocol ID (0x0001) (`protoid`, range/enum: `0..65535`).
    pub protoid: Option<u16>,
    /// Attribute Type (1 = VID) (`attrtype`, range/enum: `1..255`).
    pub attrtype: Option<u8>,
    /// Attribute Length (`attrlen`, range/enum: `2..255`).
    pub attrlen: Option<u8>,
    /// GARP Event (0=LeaveAll, 1=JoinEmpty, 2=JoinIn, 3=LeaveEmpty, 4=LeaveIn, 5=Empty) (`event`, range/enum: `0..5`).
    pub event: Option<u8>,
    /// VLAN ID (`vid`, range/enum: `0..4095`).
    pub vid: Option<u16>,
    /// Shorthand for event=1 (`joinempty`, range/enum: `bool`).
    pub joinempty: Option<bool>,
    /// Shorthand for event=2 (`joinin`, range/enum: `bool`).
    pub joinin: Option<bool>,
    /// Shorthand for event=3 (`leaveempty`, range/enum: `bool`).
    pub leaveempty: Option<bool>,
    /// Shorthand for event=4 (`leavein`, range/enum: `bool`).
    pub leavein: Option<bool>,
    /// Shorthand for event=0 (`leaveall`, range/enum: `bool`).
    pub leaveall: Option<bool>,
    /// Attribute EndMark (0x00) (`endmark`, range/enum: `0..255`).
    pub endmark: Option<u8>,
}

impl<'a> GvrpSpec {
    /// Applies a single parsed `gvrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("protoid", FieldVal::U64(v)) => {
                self.protoid = Some(u16::try_from(*v).map_err(|_| "protoid out of range")?)
            }
            ("attrtype", FieldVal::U64(v)) => {
                self.attrtype = Some(u8::try_from(*v).map_err(|_| "attrtype out of range")?)
            }
            ("attrlen", FieldVal::U64(v)) => {
                self.attrlen = Some(u8::try_from(*v).map_err(|_| "attrlen out of range")?)
            }
            ("event", FieldVal::U64(v)) => {
                self.event = Some(u8::try_from(*v).map_err(|_| "event out of range")?)
            }
            ("vid", FieldVal::U64(v)) => {
                self.vid = Some(u16::try_from(*v).map_err(|_| "vid out of range")?)
            }
            ("joinempty", FieldVal::Bool(v)) => self.joinempty = Some(*v),
            ("joinempty", FieldVal::Flag) => self.joinempty = Some(true),
            ("joinin", FieldVal::Bool(v)) => self.joinin = Some(*v),
            ("joinin", FieldVal::Flag) => self.joinin = Some(true),
            ("leaveempty", FieldVal::Bool(v)) => self.leaveempty = Some(*v),
            ("leaveempty", FieldVal::Flag) => self.leaveempty = Some(true),
            ("leavein", FieldVal::Bool(v)) => self.leavein = Some(*v),
            ("leavein", FieldVal::Flag) => self.leavein = Some(true),
            ("leaveall", FieldVal::Bool(v)) => self.leaveall = Some(*v),
            ("leaveall", FieldVal::Flag) => self.leaveall = Some(true),
            ("endmark", FieldVal::U64(v)) => {
                self.endmark = Some(u8::try_from(*v).map_err(|_| "endmark out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! IEEE 802.1D GARP Multicast Registration Protocol (`gmrp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.1D-2004. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.1D GARP Multicast Registration Protocol (`gmrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GmrpSpec {
    /// GARP Protocol ID (0x0001) (`protoid`, range/enum: `0..65535`).
    pub protoid: Option<u16>,
    /// Attribute Type (1=Group, 2=ServiceReq) (`attrtype`, range/enum: `1..2`).
    pub attrtype: Option<u8>,
    /// Attribute Length (`attrlen`, range/enum: `3..8`).
    pub attrlen: Option<u8>,
    /// GARP Event (0=LeaveAll..5=Empty) (`event`, range/enum: `0..5`).
    pub event: Option<u8>,
    /// Service requirement (0=AllGroups, 1=AllUnreg) (`service`, range/enum: `0..1`).
    pub service: Option<u8>,
    /// Multicast group MAC when attrtype=1 (`groupmac`, range/enum: `MAC`).
    pub groupmac: Option<[u8; 6]>,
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
}

impl<'a> GmrpSpec {
    /// Applies a single parsed `gmrp` modifier onto this specification.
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
            ("service", FieldVal::U64(v)) => {
                self.service = Some(u8::try_from(*v).map_err(|_| "service out of range")?)
            }
            ("groupmac", FieldVal::Mac(v)) => self.groupmac = Some(*v),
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
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

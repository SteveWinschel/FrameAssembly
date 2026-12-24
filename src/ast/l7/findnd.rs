//! Find Identification of Network Devices (`findnd`) Abstract Syntax Tree definitions.
//!
//! Standard: FIND Device Identification Protocol (UDP 1001). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Find Identification of Network Devices (`findnd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FindndSpec<'a> {
    /// FIND opcode (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u8>,
    /// Target hardware identifier/MAC (`targethw`, range/enum: `6B`).
    pub targethw: Option<Vec<u8>>,
    /// Target device type name (`targettype`, range/enum: `0..64B`).
    pub targettype: Option<&'a str>,
    /// Target location/position (`targetpos`, range/enum: `0..64B`).
    pub targetpos: Option<&'a str>,
    /// Device literal name (`literalname`, range/enum: `0..64B`).
    pub literalname: Option<&'a str>,
    /// Manufacturer code (`mfgcode`, range/enum: `0..65535`).
    pub mfgcode: Option<u16>,
}

impl<'a> FindndSpec<'a> {
    /// Applies a single parsed `findnd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("targethw", FieldVal::Bytes(v)) => self.targethw = Some(v.clone()),
            ("targettype", FieldVal::Str(v)) => self.targettype = Some(*v),
            ("targetpos", FieldVal::Str(v)) => self.targetpos = Some(*v),
            ("literalname", FieldVal::Str(v)) => self.literalname = Some(*v),
            ("mfgcode", FieldVal::U64(v)) => {
                self.mfgcode = Some(u16::try_from(*v).map_err(|_| "mfgcode out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

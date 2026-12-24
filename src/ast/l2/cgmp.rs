//! Cisco Group Management Protocol (CGMP) (`cgmp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco CGMP Specification (EtherType 0x2001 / SNAP 00:00:0C:2001). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Cisco Group Management Protocol (CGMP) (`cgmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CgmpSpec {
    /// CGMP version (1) (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// CGMP type (0=Join, 1=Leave) (`msgtype`, range/enum: `0..1`).
    pub msgtype: Option<u8>,
    /// Shorthand for msgtype=0 (`join`, range/enum: `bool`).
    pub join: Option<bool>,
    /// Shorthand for msgtype=1 (`leave`, range/enum: `bool`).
    pub leave: Option<bool>,
    /// Number of (GDA, USA) entries (`count`, range/enum: `0..255`).
    pub count: Option<u8>,
    /// Reserved 16-bit field (`reserved`, range/enum: `0..65535`).
    pub reserved: Option<u16>,
    /// Group Destination Address MAC (`gda`, range/enum: `MAC`).
    pub gda: Option<[u8; 6]>,
    /// Unicast Source Address MAC (`usa`, range/enum: `MAC`).
    pub usa: Option<[u8; 6]>,
    /// Optional second GDA MAC (`gda2`, range/enum: `MAC`).
    pub gda2: Option<[u8; 6]>,
    /// Optional second USA MAC (`usa2`, range/enum: `MAC`).
    pub usa2: Option<[u8; 6]>,
}

impl<'a> CgmpSpec {
    /// Applies a single parsed `cgmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("join", FieldVal::Bool(v)) => self.join = Some(*v),
            ("join", FieldVal::Flag) => self.join = Some(true),
            ("leave", FieldVal::Bool(v)) => self.leave = Some(*v),
            ("leave", FieldVal::Flag) => self.leave = Some(true),
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u8::try_from(*v).map_err(|_| "count out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u16::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("gda", FieldVal::Mac(v)) => self.gda = Some(*v),
            ("usa", FieldVal::Mac(v)) => self.usa = Some(*v),
            ("gda2", FieldVal::Mac(v)) => self.gda2 = Some(*v),
            ("usa2", FieldVal::Mac(v)) => self.usa2 = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

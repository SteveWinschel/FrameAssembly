//! Link Layer Topology Discovery (LLTD) (`lltd`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft LLTD Protocol Specification (MS-LLTD). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Link Layer Topology Discovery (LLTD) (`lltd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LltdSpec {
    /// LLTD protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Type of Service (0=Topology, 1=Quick, 2=QoS) (`tos`, range/enum: `0..2`).
    pub tos: Option<u8>,
    /// Reserved header byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// Function code (0=Discover, 1=Hello, 2=Emit, 3=Train, ...) (`function`, range/enum: `0..12`).
    pub function: Option<u8>,
    /// Real destination MAC address (`realdst`, range/enum: `MAC`).
    pub realdst: Option<[u8; 6]>,
    /// Real source MAC address (`realsrc`, range/enum: `MAC`).
    pub realsrc: Option<[u8; 6]>,
    /// 16-bit Sequence Number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Discover Generation Number (`gennum`, range/enum: `0..65535`).
    pub gennum: Option<u16>,
    /// Station count (`numstations`, range/enum: `0..65535`).
    pub numstations: Option<u16>,
    /// Shorthand for function=0 (`discover`, range/enum: `bool`).
    pub discover: Option<bool>,
    /// Shorthand for function=1 (`hello`, range/enum: `bool`).
    pub hello: Option<bool>,
    /// Shorthand for function=7 (`query`, range/enum: `bool`).
    pub query: Option<bool>,
    /// Shorthand for function=9 (`reset`, range/enum: `bool`).
    pub reset: Option<bool>,
}

impl<'a> LltdSpec {
    /// Applies a single parsed `lltd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("tos", FieldVal::U64(v)) => {
                self.tos = Some(u8::try_from(*v).map_err(|_| "tos out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("function", FieldVal::U64(v)) => {
                self.function = Some(u8::try_from(*v).map_err(|_| "function out of range")?)
            }
            ("realdst", FieldVal::Mac(v)) => self.realdst = Some(*v),
            ("realsrc", FieldVal::Mac(v)) => self.realsrc = Some(*v),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("gennum", FieldVal::U64(v)) => {
                self.gennum = Some(u16::try_from(*v).map_err(|_| "gennum out of range")?)
            }
            ("numstations", FieldVal::U64(v)) => {
                self.numstations = Some(u16::try_from(*v).map_err(|_| "numstations out of range")?)
            }
            ("discover", FieldVal::Bool(v)) => self.discover = Some(*v),
            ("discover", FieldVal::Flag) => self.discover = Some(true),
            ("hello", FieldVal::Bool(v)) => self.hello = Some(*v),
            ("hello", FieldVal::Flag) => self.hello = Some(true),
            ("query", FieldVal::Bool(v)) => self.query = Some(*v),
            ("query", FieldVal::Flag) => self.query = Some(true),
            ("reset", FieldVal::Bool(v)) => self.reset = Some(*v),
            ("reset", FieldVal::Flag) => self.reset = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

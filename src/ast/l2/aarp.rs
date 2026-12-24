//! AppleTalk Address Resolution Protocol (AARP) (`aarp`) Abstract Syntax Tree definitions.
//!
//! Standard: Inside AppleTalk (2nd Ed.) Ch. 3. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// AppleTalk Address Resolution Protocol (AARP) (`aarp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AarpSpec {
    /// Hardware address type (1=Ethernet) (`hwtype`, range/enum: `0..65535`).
    pub hwtype: Option<u16>,
    /// Protocol type (0x809B=AppleTalk) (`prototype`, range/enum: `0..65535`).
    pub prototype: Option<u16>,
    /// Hardware address length (`hwlen`, range/enum: `1..16`).
    pub hwlen: Option<u8>,
    /// Protocol address length (`protolen`, range/enum: `1..16`).
    pub protolen: Option<u8>,
    /// Opcode (1=Request, 2=Response, 3=Probe) (`opcode`, range/enum: `1..3`).
    pub opcode: Option<u16>,
    /// Shorthand for opcode=1 (`request`, range/enum: `bool`).
    pub request: Option<bool>,
    /// Shorthand for opcode=2 (`response`, range/enum: `bool`).
    pub response: Option<bool>,
    /// Shorthand for opcode=3 (`probe`, range/enum: `bool`).
    pub probe: Option<bool>,
    /// Source hardware MAC (`srchw`, range/enum: `MAC`).
    pub srchw: Option<[u8; 6]>,
    /// Source AppleTalk network number (`srcnet`, range/enum: `0..65535`).
    pub srcnet: Option<u16>,
    /// Source AppleTalk node ID (`srcnode`, range/enum: `0..255`).
    pub srcnode: Option<u8>,
    /// Target hardware MAC (`dsthw`, range/enum: `MAC`).
    pub dsthw: Option<[u8; 6]>,
    /// Target AppleTalk network number (`dstnet`, range/enum: `0..65535`).
    pub dstnet: Option<u16>,
    /// Target AppleTalk node ID (`dstnode`, range/enum: `0..255`).
    pub dstnode: Option<u8>,
}

impl<'a> AarpSpec {
    /// Applies a single parsed `aarp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hwtype", FieldVal::U64(v)) => {
                self.hwtype = Some(u16::try_from(*v).map_err(|_| "hwtype out of range")?)
            }
            ("prototype", FieldVal::U64(v)) => {
                self.prototype = Some(u16::try_from(*v).map_err(|_| "prototype out of range")?)
            }
            ("hwlen", FieldVal::U64(v)) => {
                self.hwlen = Some(u8::try_from(*v).map_err(|_| "hwlen out of range")?)
            }
            ("protolen", FieldVal::U64(v)) => {
                self.protolen = Some(u8::try_from(*v).map_err(|_| "protolen out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u16::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("request", FieldVal::Bool(v)) => self.request = Some(*v),
            ("request", FieldVal::Flag) => self.request = Some(true),
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("probe", FieldVal::Bool(v)) => self.probe = Some(*v),
            ("probe", FieldVal::Flag) => self.probe = Some(true),
            ("srchw", FieldVal::Mac(v)) => self.srchw = Some(*v),
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u16::try_from(*v).map_err(|_| "srcnet out of range")?)
            }
            ("srcnode", FieldVal::U64(v)) => {
                self.srcnode = Some(u8::try_from(*v).map_err(|_| "srcnode out of range")?)
            }
            ("dsthw", FieldVal::Mac(v)) => self.dsthw = Some(*v),
            ("dstnet", FieldVal::U64(v)) => {
                self.dstnet = Some(u16::try_from(*v).map_err(|_| "dstnet out of range")?)
            }
            ("dstnode", FieldVal::U64(v)) => {
                self.dstnode = Some(u8::try_from(*v).map_err(|_| "dstnode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Internet Cache Protocol (`icp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2186. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Internet Cache Protocol (`icp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IcpSpec<'a> {
    /// Opcode 1 (ICP_OP_QUERY) (`query`, range/enum: `bool`).
    pub query: bool,
    /// Opcode 2 (ICP_OP_HIT) (`hit`, range/enum: `bool`).
    pub hit: bool,
    /// Opcode 3 (ICP_OP_MISS) (`miss`, range/enum: `bool`).
    pub miss: bool,
    /// Opcode 4 (ICP_OP_ERR) (`err`, range/enum: `bool`).
    pub err: bool,
    /// Opcode 22 (ICP_OP_DENIED) (`denied`, range/enum: `bool`).
    pub denied: bool,
    /// ICP opcode (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u8>,
    /// ICP version (`version`, range/enum: `2..3`).
    pub version: Option<u8>,
    /// Request number (`reqnum`, range/enum: `0..4294967295`).
    pub reqnum: Option<u32>,
    /// Options bitmask (`options`, range/enum: `0..4294967295`).
    pub options: Option<u32>,
    /// Option data (e.g. RTT) (`optdata`, range/enum: `0..4294967295`).
    pub optdata: Option<u32>,
    /// Sender host address (`sender`, range/enum: `IPv4`).
    pub sender: Option<IpAddr>,
    /// Null-terminated URL payload (`url`, range/enum: `ASCII`).
    pub url: Option<&'a str>,
}

impl<'a> IcpSpec<'a> {
    /// Applies a single parsed `icp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("query", FieldVal::Flag) => self.query = true,
            ("hit", FieldVal::Flag) => self.hit = true,
            ("miss", FieldVal::Flag) => self.miss = true,
            ("err", FieldVal::Flag) => self.err = true,
            ("denied", FieldVal::Flag) => self.denied = true,
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("reqnum", FieldVal::U64(v)) => {
                self.reqnum = Some(u32::try_from(*v).map_err(|_| "reqnum out of range")?)
            }
            ("options", FieldVal::U64(v)) => {
                self.options = Some(u32::try_from(*v).map_err(|_| "options out of range")?)
            }
            ("optdata", FieldVal::U64(v)) => {
                self.optdata = Some(u32::try_from(*v).map_err(|_| "optdata out of range")?)
            }
            ("sender", FieldVal::Ip(v)) => self.sender = Some(*v),
            ("url", FieldVal::Str(v)) => self.url = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

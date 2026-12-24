//! Ipsilon Flow Management Protocol (IFMP) (`ifmp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1953 (IANA 101). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Ipsilon Flow Management Protocol (IFMP) (`ifmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IfmpSpec {
    /// IFMP version (1) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// IFMP message type (1=Redirect, 2=Reclaim, 3=ReclaimAck, 4=Error) (`optype`, range/enum: `1..255`).
    pub optype: Option<u8>,
    /// Reserved field (`reserved`, range/enum: `0..65535`).
    pub reserved: Option<u16>,
    /// IFMP message length in octets (`msglen`, range/enum: `8..65535`).
    pub msglen: Option<u32>,
    /// Optional flow/label binding identifier (`flowid`, range/enum: `0..4294967295`).
    pub flowid: Option<u32>,
}

impl<'a> IfmpSpec {
    /// Applies a single parsed `ifmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("optype", FieldVal::U64(v)) => {
                self.optype = Some(u8::try_from(*v).map_err(|_| "optype out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u16::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u32::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("flowid", FieldVal::U64(v)) => {
                self.flowid = Some(u32::try_from(*v).map_err(|_| "flowid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Network Virtualization Using GRE (NVGRE) (`nvgre`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7637 (IP proto 47, GRE K=1, Protocol=0x6558). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Network Virtualization Using GRE (NVGRE) (`nvgre`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NvgreSpec {
    /// 24-bit Virtual Subnet Identifier (`vsid`, range/enum: `0..16777215`).
    pub vsid: Option<u32>,
    /// 8-bit Flow ID entropy (`flowid`, range/enum: `0..255`).
    pub flowid: Option<u8>,
    /// Inner Ethernet II frame bytes (`innerframe`, range/enum: `bytes`).
    pub innerframe: Option<Vec<u8>>,
}

impl<'a> NvgreSpec {
    /// Applies a single parsed `nvgre` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("vsid", FieldVal::U64(v)) => {
                self.vsid = Some(u32::try_from(*v).map_err(|_| "vsid out of range")?);
            }
            ("flowid", FieldVal::U64(v)) => {
                self.flowid = Some(u8::try_from(*v).map_err(|_| "flowid out of range")?);
            }
            ("innerframe", FieldVal::Bytes(v)) => self.innerframe = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

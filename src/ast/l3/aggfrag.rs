//! AGGFRAG / IP-TFS Payload Header (RFC 9347) (`aggfrag`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 9347 (IANA 144). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AGGFRAG / IP-TFS Payload Header (RFC 9347) (`aggfrag`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AggfragSpec {
    /// AGGFRAG subtype (0=Basic, 1=Congestion Control) (`subtype`, range/enum: `0..255`).
    pub subtype: Option<u8>,
    /// AGGFRAG control flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Block offset to first complete inner packet (`blkoffset`, range/enum: `0..65535`).
    pub blkoffset: Option<u16>,
    /// Aggregated/fragmented inner data block (`datablock`, range/enum: `bytes`).
    pub datablock: Option<Vec<u8>>,
}

impl<'a> AggfragSpec {
    /// Applies a single parsed `aggfrag` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("blkoffset", FieldVal::U64(v)) => {
                self.blkoffset = Some(u16::try_from(*v).map_err(|_| "blkoffset out of range")?);
            }
            ("datablock", FieldVal::Bytes(v)) => self.datablock = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

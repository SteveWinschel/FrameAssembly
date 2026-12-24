//! Source Demand Routing Protocol (SDRP) (`sdrp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1940 (IANA 42). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Source Demand Routing Protocol (SDRP) (`sdrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SdrpSpec {
    /// Next header IP protocol number (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Header extension length (`hdrext`, range/enum: `0..255`).
    pub hdrext: Option<u8>,
    /// SDRP flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Route data length (`routelen`, range/enum: `0..255`).
    pub routelen: Option<u8>,
    /// Pointer to active route segment (`pointer`, range/enum: `0..65535`).
    pub pointer: Option<u16>,
    /// Encoded source-demand hops (`routedata`, range/enum: `bytes`).
    pub routedata: Option<Vec<u8>>,
}

impl<'a> SdrpSpec {
    /// Applies a single parsed `sdrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("hdrext", FieldVal::U64(v)) => {
                self.hdrext = Some(u8::try_from(*v).map_err(|_| "hdrext out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("routelen", FieldVal::U64(v)) => {
                self.routelen = Some(u8::try_from(*v).map_err(|_| "routelen out of range")?);
            }
            ("pointer", FieldVal::U64(v)) => {
                self.pointer = Some(u16::try_from(*v).map_err(|_| "pointer out of range")?);
            }
            ("routedata", FieldVal::Bytes(v)) => self.routedata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

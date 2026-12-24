//! iWARP MPA (`iwarpmpa`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5044 (Marker PDU Aligned Framing for TCP Specification). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// iWARP MPA (`iwarpmpa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IwarpmpaSpec {
    /// Use 'MPA ID Rep Frame' magic instead of 'MPA ID Req Frame' (`isreply`, range/enum: `flag`).
    pub isreply: Option<bool>,
    /// M-bit: request MPA markers (`marker`, range/enum: `flag`).
    pub marker: Option<bool>,
    /// C-bit: enable CRC-32C protection (`crc`, range/enum: `flag`).
    pub crc: Option<bool>,
    /// R-bit: connection rejected by responder (`rejected`, range/enum: `flag`).
    pub rejected: Option<bool>,
    /// S-bit: Enhanced RDMA Connection negotiation (`enhanced`, range/enum: `flag`).
    pub enhanced: Option<bool>,
    /// MPA protocol revision (1 per RFC 5044) (`revision`, range/enum: `0..255`).
    pub revision: Option<u8>,
    /// Inbound RDMA Read Queue Depth (enhanced mode) (`ird`, range/enum: `0..16383`).
    pub ird: Option<u16>,
    /// Outbound RDMA Read Queue Depth (enhanced mode) (`ord`, range/enum: `0..16383`).
    pub ord: Option<u16>,
    /// Optional private data bytes after header (`privdata`, range/enum: `0..512 bytes`).
    pub privdata: Option<Vec<u8>>,
}

impl<'a> IwarpmpaSpec {
    /// Applies a single parsed `iwarpmpa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("isreply", FieldVal::Bool(v)) => self.isreply = Some(*v),
            ("isreply", FieldVal::Flag) => self.isreply = Some(true),
            ("marker", FieldVal::Bool(v)) => self.marker = Some(*v),
            ("marker", FieldVal::Flag) => self.marker = Some(true),
            ("crc", FieldVal::Bool(v)) => self.crc = Some(*v),
            ("crc", FieldVal::Flag) => self.crc = Some(true),
            ("rejected", FieldVal::Bool(v)) => self.rejected = Some(*v),
            ("rejected", FieldVal::Flag) => self.rejected = Some(true),
            ("enhanced", FieldVal::Bool(v)) => self.enhanced = Some(*v),
            ("enhanced", FieldVal::Flag) => self.enhanced = Some(true),
            ("revision", FieldVal::U64(v)) => {
                self.revision = Some(u8::try_from(*v).map_err(|_| "revision out of range")?);
            }
            ("ird", FieldVal::U64(v)) => {
                self.ird = Some(u16::try_from(*v).map_err(|_| "ird out of range")?);
            }
            ("ord", FieldVal::U64(v)) => {
                self.ord = Some(u16::try_from(*v).map_err(|_| "ord out of range")?);
            }
            ("privdata", FieldVal::Bytes(v)) => self.privdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

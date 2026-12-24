//! DTCP-IP Content Protection Protocol (`dtcpip`) Abstract Syntax Tree definitions.
//!
//! Standard: DTLA DTCP-IP Specification (TCP). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DTCP-IP Content Protection Protocol (`dtcpip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DtcpipSpec {
    /// DTCP-IP AKE/control frame type (`typeid`, range/enum: `0..255`).
    pub typeid: Option<u8>,
    /// Payload length (`length`, range/enum: `0..65535`).
    pub length: Option<u16>,
    /// Command/response type nibble (`ctype`, range/enum: `0..15`).
    pub ctype: Option<u8>,
    /// Category nibble (`category`, range/enum: `0..15`).
    pub category: Option<u8>,
    /// Authentication and Key Exchange ID (`akeid`, range/enum: `0..255`).
    pub akeid: Option<u8>,
    /// AKE subfunction (`subfunc`, range/enum: `0..255`).
    pub subfunc: Option<u8>,
    /// AKE exchange payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> DtcpipSpec {
    /// Applies a single parsed `dtcpip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("typeid", FieldVal::U64(v)) => {
                self.typeid = Some(u8::try_from(*v).map_err(|_| "typeid out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("ctype", FieldVal::U64(v)) => {
                self.ctype = Some(u8::try_from(*v).map_err(|_| "ctype out of range")?);
            }
            ("category", FieldVal::U64(v)) => {
                self.category = Some(u8::try_from(*v).map_err(|_| "category out of range")?);
            }
            ("akeid", FieldVal::U64(v)) => {
                self.akeid = Some(u8::try_from(*v).map_err(|_| "akeid out of range")?);
            }
            ("subfunc", FieldVal::U64(v)) => {
                self.subfunc = Some(u8::try_from(*v).map_err(|_| "subfunc out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

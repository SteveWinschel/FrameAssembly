//! IPv6 Destination Options Header (`ipv6opts`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8200 §4.6. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IPv6 Destination Options Header (`ipv6opts`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ipv6optsSpec {
    /// Next header protocol number (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Header extension length in 8-octet units minus 1 (`hdrextlen`, range/enum: `0..255`).
    pub hdrextlen: Option<u8>,
    /// Option type (1=PadN, 0xc9=Home Address) (`opttype`, range/enum: `0..255`).
    pub opttype: Option<u8>,
    /// Option data length in octets (`optlen`, range/enum: `0..255`).
    pub optlen: Option<u8>,
    /// Option value bytes (`optdata`, range/enum: `bytes`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> Ipv6optsSpec {
    /// Applies a single parsed `ipv6opts` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("hdrextlen", FieldVal::U64(v)) => {
                self.hdrextlen = Some(u8::try_from(*v).map_err(|_| "hdrextlen out of range")?);
            }
            ("opttype", FieldVal::U64(v)) => {
                self.opttype = Some(u8::try_from(*v).map_err(|_| "opttype out of range")?);
            }
            ("optlen", FieldVal::U64(v)) => {
                self.optlen = Some(u8::try_from(*v).map_err(|_| "optlen out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

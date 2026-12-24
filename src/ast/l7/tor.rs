//! Tor Link/OR Cell Protocol (v4+) (`tor`) Abstract Syntax Tree definitions.
//!
//! Standard: Tor Protocol Specification tor-spec.txt §3 (<https://spec.torproject.org/tor-spec/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tor Link/OR Cell Protocol (v4+) (`tor`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TorSpec {
    /// 4-byte Circuit ID (link proto >= 4) (`circid`, range/enum: `0..2^32-1`).
    pub circid: Option<u32>,
    /// Cell command (7=VERSIONS, 3=RELAY, 8=NETINFO, 129=CERTS) (`command`, range/enum: `0..=132`).
    pub command: Option<u8>,
    /// Advertised VERSIONS link protocol (`linkver`, range/enum: `3..=5`).
    pub linkver: Option<u16>,
    /// Variable-length cell payload size (`paylen`, range/enum: `0..=509`).
    pub paylen: Option<u16>,
    /// Cell payload bytes (`cellbody`, range/enum: `0..509 bytes`).
    pub cellbody: Option<Vec<u8>>,
}

impl<'a> TorSpec {
    /// Applies a single parsed `tor` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("circid", FieldVal::U64(v)) => {
                self.circid = Some(u32::try_from(*v).map_err(|_| "circid out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("linkver", FieldVal::U64(v)) => {
                self.linkver = Some(u16::try_from(*v).map_err(|_| "linkver out of range")?);
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?);
            }
            ("cellbody", FieldVal::Bytes(v)) => self.cellbody = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Extreme/Enterasys WASSP (`wassp`) Abstract Syntax Tree definitions.
//!
//! Standard: Extreme/Enterasys Wireless Access Station Session Protocol (UDP 13907/13910). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Extreme/Enterasys WASSP (`wassp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WasspSpec {
    /// WASSP header version (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// WASSP message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// WASSP packet length (`length`, range/enum: `4..65535`).
    pub length: Option<u16>,
    /// WASSP TLV payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> WasspSpec {
    /// Applies a single parsed `wassp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Nasdaq SoupBinTCP 4.0 (`soupbintcp`) Abstract Syntax Tree definitions.
//!
//! Standard: Nasdaq SoupBinTCP 4.0 Specification (nasdaqtrader.com). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Nasdaq SoupBinTCP 4.0 (`soupbintcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SoupbintcpSpec<'a> {
    /// Length of packet type + payload (`pktlen`, range/enum: `1..65535`).
    pub pktlen: Option<u16>,
    /// SoupBinTCP type (L/A/J/S/U/R/H/O/Z/+) (`pkttype`, range/enum: `1 ASCII char`).
    pub pkttype: Option<&'a str>,
    /// Optional login username (`username`, range/enum: `6 ASCII bytes`).
    pub username: Option<&'a str>,
    /// Optional login password (`password`, range/enum: `10 ASCII bytes`).
    pub password: Option<&'a str>,
    /// Optional session ID (`session`, range/enum: `10 ASCII bytes`).
    pub session: Option<&'a str>,
    /// Optional requested/next sequence number (`seqnum`, range/enum: `20 ASCII digits`).
    pub seqnum: Option<&'a str>,
    /// Optional login reject code (`rejectcode`, range/enum: `1 ASCII char`).
    pub rejectcode: Option<&'a str>,
    /// Sequenced/unsequenced message body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SoupbintcpSpec<'a> {
    /// Applies a single parsed `soupbintcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u16::try_from(*v).map_err(|_| "pktlen out of range")?);
            }
            ("pkttype", FieldVal::Str(v)) => self.pkttype = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("session", FieldVal::Str(v)) => self.session = Some(*v),
            ("seqnum", FieldVal::Str(v)) => self.seqnum = Some(*v),
            ("rejectcode", FieldVal::Str(v)) => self.rejectcode = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

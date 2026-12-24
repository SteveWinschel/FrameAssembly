//! Interlink Protocol (`interlink`) Abstract Syntax Tree definitions.
//!
//! Standard: Wireshark packet-interlink.c (magic 'IC' UDP framing). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Interlink Protocol (`interlink`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InterlinkSpec {
    /// Interlink header version (`version`, range/enum: `0..65535`).
    pub version: Option<u16>,
    /// Command code (`cmd`, range/enum: `0..65535`).
    pub cmd: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// REQ_ACK flag bit (`reqack`, range/enum: `flag`).
    pub reqack: Option<bool>,
    /// INC_ACK_PORT flag bit (`incackport`, range/enum: `flag`).
    pub incackport: Option<bool>,
    /// Block type byte (`blocktype`, range/enum: `0..255`).
    pub blocktype: Option<u8>,
    /// Block version byte (`blockver`, range/enum: `0..255`).
    pub blockver: Option<u8>,
}

impl<'a> InterlinkSpec {
    /// Applies a single parsed `interlink` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u16::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("reqack", FieldVal::Bool(v)) => self.reqack = Some(*v),
            ("reqack", FieldVal::Flag) => self.reqack = Some(true),
            ("incackport", FieldVal::Bool(v)) => self.incackport = Some(*v),
            ("incackport", FieldVal::Flag) => self.incackport = Some(true),
            ("blocktype", FieldVal::U64(v)) => {
                self.blocktype = Some(u8::try_from(*v).map_err(|_| "blocktype out of range")?);
            }
            ("blockver", FieldVal::U64(v)) => {
                self.blockver = Some(u8::try_from(*v).map_err(|_| "blockver out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Google QUIC (gQUIC) (`gquic`) Abstract Syntax Tree definitions.
//!
//! Standard: Google gQUIC Q039-Q046 Wire Format (legacy pre-RFC-9000). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Google QUIC (gQUIC) (`gquic`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GquicSpec<'a> {
    /// Public flags byte (bit0=VERSION, bit1=RESET, bit3=CID_8B) (`puflags`, range/enum: `0..127`).
    pub puflags: Option<u8>,
    /// 64-bit Connection ID (`cid`, range/enum: `0..18446744073709551615`).
    pub cid: Option<u64>,
    /// 4-byte ASCII gQUIC version tag (Q039/Q043/Q046) (`version`, range/enum: `4 bytes`).
    pub version: Option<&'a str>,
    /// Packet number (`pktnum`, range/enum: `0..4294967295`).
    pub pktnum: Option<u32>,
    /// Public Reset bit (`reset`, range/enum: `flag`).
    pub reset: Option<bool>,
    /// Optional diversification nonce (`nonce`, range/enum: `0..32 bytes`).
    pub nonce: Option<Vec<u8>>,
    /// Message authentication hash (`authhash`, range/enum: `0..12 bytes`).
    pub authhash: Option<Vec<u8>>,
}

impl<'a> GquicSpec<'a> {
    /// Applies a single parsed `gquic` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("puflags", FieldVal::U64(v)) => {
                self.puflags = Some(u8::try_from(*v).map_err(|_| "puflags out of range")?);
            }
            ("cid", FieldVal::U64(v)) => self.cid = Some(*v),
            ("version", FieldVal::Str(v)) => self.version = Some(*v),
            ("pktnum", FieldVal::U64(v)) => {
                self.pktnum = Some(u32::try_from(*v).map_err(|_| "pktnum out of range")?);
            }
            ("reset", FieldVal::Bool(v)) => self.reset = Some(*v),
            ("reset", FieldVal::Flag) => self.reset = Some(true),
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("authhash", FieldVal::Bytes(v)) => self.authhash = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

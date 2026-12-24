//! Wrapped Encapsulating Security Payload (WESP) (`wesp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5840 (IANA 141). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Wrapped Encapsulating Security Payload (WESP) (`wesp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WespSpec {
    /// Next header (50=ESP or inner IP proto in integrity-only mode) (`nxthdr`, range/enum: `0..255`).
    pub nxthdr: Option<u8>,
    /// Header length offset (0=encrypted, >=12 multiple of 4=integrity-only) (`hdrlen`, range/enum: `0..255`).
    pub hdrlen: Option<u8>,
    /// Flags (0x80=E encrypted, 0x40=P padded) (`wespflags`, range/enum: `0..255`).
    pub wespflags: Option<u8>,
    /// Reserved octet (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// IPsec Security Parameters Index (`spi`, range/enum: `0..4294967295`).
    pub spi: Option<u32>,
    /// IPsec sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
}

impl<'a> WespSpec {
    /// Applies a single parsed `wesp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nxthdr", FieldVal::U64(v)) => {
                self.nxthdr = Some(u8::try_from(*v).map_err(|_| "nxthdr out of range")?);
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("wespflags", FieldVal::U64(v)) => {
                self.wespflags = Some(u8::try_from(*v).map_err(|_| "wespflags out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("spi", FieldVal::U64(v)) => {
                self.spi = Some(u32::try_from(*v).map_err(|_| "spi out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

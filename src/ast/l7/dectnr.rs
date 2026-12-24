//! DECT-2020 New Radio (NR+) (`dectnr`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI TS 103 636-4 DECT-2020 NR+ MAC/PHY. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DECT-2020 New Radio (NR+) (`dectnr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DectnrSpec {
    /// Physical header format (`hdrfmt`, range/enum: `0..7`).
    pub hdrfmt: Option<u8>,
    /// Packet length unit (slots/subslots) (`lentype`, range/enum: `0..1`).
    pub lentype: Option<u8>,
    /// Encoded packet length (`pktlen`, range/enum: `0..15`).
    pub pktlen: Option<u8>,
    /// Short network ID (`shortnwid`, range/enum: `0..255`).
    pub shortnwid: Option<u8>,
    /// Transmitter short RD ID (`txid`, range/enum: `0..65535`).
    pub txid: Option<u16>,
    /// DECT NR+ MAC PDU bytes (`macpdu`, range/enum: `0..1400B`).
    pub macpdu: Option<Vec<u8>>,
}

impl<'a> DectnrSpec {
    /// Applies a single parsed `dectnr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hdrfmt", FieldVal::U64(v)) => {
                self.hdrfmt = Some(u8::try_from(*v).map_err(|_| "hdrfmt out of range")?);
            }
            ("lentype", FieldVal::U64(v)) => {
                self.lentype = Some(u8::try_from(*v).map_err(|_| "lentype out of range")?);
            }
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u8::try_from(*v).map_err(|_| "pktlen out of range")?);
            }
            ("shortnwid", FieldVal::U64(v)) => {
                self.shortnwid = Some(u8::try_from(*v).map_err(|_| "shortnwid out of range")?);
            }
            ("txid", FieldVal::U64(v)) => {
                self.txid = Some(u16::try_from(*v).map_err(|_| "txid out of range")?);
            }
            ("macpdu", FieldVal::Bytes(v)) => self.macpdu = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! Xerox PARC Universal Packet (PUP) (`pup`) Abstract Syntax Tree definitions.
//!
//! Standard: Boggs et al., IEEE Trans. Comm. 1980 (IANA 12). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Xerox PARC Universal Packet (PUP) (`pup`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PupSpec {
    /// Total PUP length including 20B header and 2B checksum (`puplen`, range/enum: `22..554`).
    pub puplen: Option<u16>,
    /// Transport control / hop count (`tctrl`, range/enum: `0..255`).
    pub tctrl: Option<u8>,
    /// PUP packet type (`ptype`, range/enum: `0..255`).
    pub ptype: Option<u8>,
    /// 32-bit PUP identifier (`pupid`, range/enum: `0..4294967295`).
    pub pupid: Option<u32>,
    /// Destination network (`dstnet`, range/enum: `0..255`).
    pub dstnet: Option<u8>,
    /// Destination host (`dsthost`, range/enum: `0..255`).
    pub dsthost: Option<u8>,
    /// Destination socket (`dstsock`, range/enum: `0..4294967295`).
    pub dstsock: Option<u32>,
    /// Source network (`srcnet`, range/enum: `0..255`).
    pub srcnet: Option<u8>,
    /// Source host (`srchost`, range/enum: `0..255`).
    pub srchost: Option<u8>,
    /// Source socket (`srcsock`, range/enum: `0..4294967295`).
    pub srcsock: Option<u32>,
    /// PUP checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
}

impl<'a> PupSpec {
    /// Applies a single parsed `pup` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("puplen", FieldVal::U64(v)) => {
                self.puplen = Some(u16::try_from(*v).map_err(|_| "puplen out of range")?);
            }
            ("tctrl", FieldVal::U64(v)) => {
                self.tctrl = Some(u8::try_from(*v).map_err(|_| "tctrl out of range")?);
            }
            ("ptype", FieldVal::U64(v)) => {
                self.ptype = Some(u8::try_from(*v).map_err(|_| "ptype out of range")?);
            }
            ("pupid", FieldVal::U64(v)) => {
                self.pupid = Some(u32::try_from(*v).map_err(|_| "pupid out of range")?);
            }
            ("dstnet", FieldVal::U64(v)) => {
                self.dstnet = Some(u8::try_from(*v).map_err(|_| "dstnet out of range")?);
            }
            ("dsthost", FieldVal::U64(v)) => {
                self.dsthost = Some(u8::try_from(*v).map_err(|_| "dsthost out of range")?);
            }
            ("dstsock", FieldVal::U64(v)) => {
                self.dstsock = Some(u32::try_from(*v).map_err(|_| "dstsock out of range")?);
            }
            ("srcnet", FieldVal::U64(v)) => {
                self.srcnet = Some(u8::try_from(*v).map_err(|_| "srcnet out of range")?);
            }
            ("srchost", FieldVal::U64(v)) => {
                self.srchost = Some(u8::try_from(*v).map_err(|_| "srchost out of range")?);
            }
            ("srcsock", FieldVal::U64(v)) => {
                self.srcsock = Some(u32::try_from(*v).map_err(|_| "srcsock out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

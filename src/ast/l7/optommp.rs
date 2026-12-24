//! Opto 22 OptoMMP Memory Map Protocol (`optommp`) Abstract Syntax Tree definitions.
//!
//! Standard: Opto 22 OptoMMP Protocol Guide (Doc 1465, UDP/TCP 2001). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Opto 22 OptoMMP Memory Map Protocol (`optommp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OptommpSpec {
    /// IEEE 1394-style destination ID (`destid`, range/enum: `0..65535`).
    pub destid: Option<u16>,
    /// Transaction label (`tl`, range/enum: `0..63`).
    pub tl: Option<u8>,
    /// Transaction code (4=ReadQuad, 5=ReadBlock, 0=WriteQuad) (`tcode`, range/enum: `0..15`).
    pub tcode: Option<u8>,
    /// Source ID (`srcid`, range/enum: `0..65535`).
    pub srcid: Option<u16>,
    /// Memory-map destination offset (`dstoffset`, range/enum: `48-bit`).
    pub dstoffset: Option<u64>,
    /// Block data length (`datalen`, range/enum: `0..65535`).
    pub datalen: Option<u16>,
    /// Response code (`rcode`, range/enum: `0..15`).
    pub rcode: Option<u8>,
    /// Quadlet or block data (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> OptommpSpec {
    /// Applies a single parsed `optommp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("destid", FieldVal::U64(v)) => {
                self.destid = Some(u16::try_from(*v).map_err(|_| "destid out of range")?);
            }
            ("tl", FieldVal::U64(v)) => {
                self.tl = Some(u8::try_from(*v).map_err(|_| "tl out of range")?);
            }
            ("tcode", FieldVal::U64(v)) => {
                self.tcode = Some(u8::try_from(*v).map_err(|_| "tcode out of range")?);
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u16::try_from(*v).map_err(|_| "srcid out of range")?);
            }
            ("dstoffset", FieldVal::U64(v)) => self.dstoffset = Some(*v),
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("rcode", FieldVal::U64(v)) => {
                self.rcode = Some(u8::try_from(*v).map_err(|_| "rcode out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

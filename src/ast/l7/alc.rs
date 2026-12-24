//! Asynchronous Layered Coding (LCT/ALC) (`alc`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5775 ALC / RFC 5651 LCT Multicast Transport. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Asynchronous Layered Coding (LCT/ALC) (`alc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlcSpec {
    /// LCT version nibble (`version`, range/enum: `1..2`).
    pub version: Option<u8>,
    /// Protocol-specific indication (`psi`, range/enum: `0..3`).
    pub psi: Option<u8>,
    /// LCT header length in 32-bit words (`hdrlen`, range/enum: `4..64`).
    pub hdrlen: Option<u8>,
    /// FEC payload codepoint (`codepoint`, range/enum: `0..255`).
    pub codepoint: Option<u8>,
    /// Congestion control information (`cci`, range/enum: `0..4294967295`).
    pub cci: Option<u32>,
    /// Transport Session Identifier (`tsi`, range/enum: `0..4294967295`).
    pub tsi: Option<u32>,
    /// Transport Object Identifier (`toi`, range/enum: `0..4294967295`).
    pub toi: Option<u32>,
    /// FEC object payload bytes (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> AlcSpec {
    /// Applies a single parsed `alc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("psi", FieldVal::U64(v)) => {
                self.psi = Some(u8::try_from(*v).map_err(|_| "psi out of range")?);
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("codepoint", FieldVal::U64(v)) => {
                self.codepoint = Some(u8::try_from(*v).map_err(|_| "codepoint out of range")?);
            }
            ("cci", FieldVal::U64(v)) => {
                self.cci = Some(u32::try_from(*v).map_err(|_| "cci out of range")?);
            }
            ("tsi", FieldVal::U64(v)) => {
                self.tsi = Some(u32::try_from(*v).map_err(|_| "tsi out of range")?);
            }
            ("toi", FieldVal::U64(v)) => {
                self.toi = Some(u32::try_from(*v).map_err(|_| "toi out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

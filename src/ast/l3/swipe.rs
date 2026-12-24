//! swIPe IP Security Protocol (`swipe`) Abstract Syntax Tree definitions.
//!
//! Standard: Ioannidis & Blaze (swIPe, Columbia 1993) / IANA 53. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// swIPe IP Security Protocol (`swipe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SwipeSpec {
    /// swIPe packet type (`ptype`, range/enum: `0..255`).
    pub ptype: Option<u8>,
    /// Header length in bytes (`hdrlen`, range/enum: `4..255`).
    pub hdrlen: Option<u8>,
    /// swIPe security policy identifier (`policyid`, range/enum: `0..4294967295`).
    pub policyid: Option<u32>,
    /// Packet sequence number (`pktseq`, range/enum: `0..4294967295`).
    pub pktseq: Option<u32>,
    /// Authenticator / integrity check bytes (`auth`, range/enum: `bytes`).
    pub auth: Option<Vec<u8>>,
}

impl<'a> SwipeSpec {
    /// Applies a single parsed `swipe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ptype", FieldVal::U64(v)) => {
                self.ptype = Some(u8::try_from(*v).map_err(|_| "ptype out of range")?);
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("policyid", FieldVal::U64(v)) => {
                self.policyid = Some(u32::try_from(*v).map_err(|_| "policyid out of range")?);
            }
            ("pktseq", FieldVal::U64(v)) => {
                self.pktseq = Some(u32::try_from(*v).map_err(|_| "pktseq out of range")?);
            }
            ("auth", FieldVal::Bytes(v)) => self.auth = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! ITU-T Q.921 LAPD over UDP (`lapd`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Recommendation Q.921 (LAPD carried over UDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ITU-T Q.921 LAPD over UDP (`lapd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LapdSpec {
    /// Service Access Point Identifier (0=Q.931, 16=X.25, 63=TEI) (`sapi`, range/enum: `0..63`).
    pub sapi: Option<u8>,
    /// Command/Response bit (`cr`, range/enum: `flag`).
    pub cr: Option<bool>,
    /// Terminal Endpoint Identifier (`tei`, range/enum: `0..127`).
    pub tei: Option<u8>,
    /// Frame type (0=I-frame, 1=S-frame, 2=U-frame) (`ftype`, range/enum: `0..2`).
    pub ftype: Option<u8>,
    /// Send sequence number N(S) (`sendseq`, range/enum: `0..127`).
    pub sendseq: Option<u8>,
    /// Receive sequence number N(R) (`nr`, range/enum: `0..127`).
    pub nr: Option<u8>,
    /// Poll/Final bit (`pf`, range/enum: `flag`).
    pub pf: Option<bool>,
    /// Optional Layer 3 payload (e.g., Q.931) (`l3bytes`, range/enum: `0..512 bytes`).
    pub l3bytes: Option<Vec<u8>>,
}

impl<'a> LapdSpec {
    /// Applies a single parsed `lapd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sapi", FieldVal::U64(v)) => {
                self.sapi = Some(u8::try_from(*v).map_err(|_| "sapi out of range")?);
            }
            ("cr", FieldVal::Bool(v)) => self.cr = Some(*v),
            ("cr", FieldVal::Flag) => self.cr = Some(true),
            ("tei", FieldVal::U64(v)) => {
                self.tei = Some(u8::try_from(*v).map_err(|_| "tei out of range")?);
            }
            ("ftype", FieldVal::U64(v)) => {
                self.ftype = Some(u8::try_from(*v).map_err(|_| "ftype out of range")?);
            }
            ("sendseq", FieldVal::U64(v)) => {
                self.sendseq = Some(u8::try_from(*v).map_err(|_| "sendseq out of range")?);
            }
            ("nr", FieldVal::U64(v)) => {
                self.nr = Some(u8::try_from(*v).map_err(|_| "nr out of range")?);
            }
            ("pf", FieldVal::Bool(v)) => self.pf = Some(*v),
            ("pf", FieldVal::Flag) => self.pf = Some(true),
            ("l3bytes", FieldVal::Bytes(v)) => self.l3bytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

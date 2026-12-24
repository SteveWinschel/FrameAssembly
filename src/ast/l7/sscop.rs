//! ITU-T Q.2110 SSCOP over UDP (`sscop`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Recommendation Q.2110 (SSCOP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ITU-T Q.2110 SSCOP over UDP (`sscop`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SscopSpec {
    /// SSCOP PDU type (8=SD, 1=BGN, 2=BGAK, 11=STAT) (`pdutype`, range/enum: `0..15`).
    pub pdutype: Option<u8>,
    /// Trailing pad length (`padlen`, range/enum: `0..3`).
    pub padlen: Option<u8>,
    /// 24-bit send sequence number N(S) (`seqno`, range/enum: `0..16777215`).
    pub seqno: Option<u32>,
    /// Maximum acceptable sequence number N(MR) (`mr`, range/enum: `0..16777215`).
    pub mr: Option<u32>,
    /// SSCOP PDU body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SscopSpec {
    /// Applies a single parsed `sscop` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("mr", FieldVal::U64(v)) => {
                self.mr = Some(u32::try_from(*v).map_err(|_| "mr out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

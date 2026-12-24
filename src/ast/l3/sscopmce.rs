//! SSCOPMCE (ITU-T Q.2111) (`sscopmce`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Q.2111 (IANA 128). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// SSCOPMCE (ITU-T Q.2111) (`sscopmce`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SscopmceSpec {
    /// SSCOPMCE PDU type (1=BGN, 2=BGAK, 3=END, 4=ENDAK, 5=RS, 8=SD, 10=POLL, 11=STAT) (`pdutype`, range/enum: `0..15`).
    pub pdutype: Option<u8>,
    /// Padding length in octets (`padlen`, range/enum: `0..3`).
    pub padlen: Option<u8>,
    /// 24-bit send sequence number N(S) (`sendseq`, range/enum: `0..16777215`).
    pub sendseq: Option<u32>,
}

impl<'a> SscopmceSpec {
    /// Applies a single parsed `sscopmce` modifier onto this specification.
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
            ("sendseq", FieldVal::U64(v)) => {
                self.sendseq = Some(u32::try_from(*v).map_err(|_| "sendseq out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

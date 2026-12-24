//! MPLS Static PW MAC Withdraw (RFC 7392) (`mplsmac`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7392 (GAL Label 13 + G-ACh 0x0028). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS Static PW MAC Withdraw (RFC 7392) (`mplsmac`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplsmacSpec {
    /// Reserved/flags word (`reserved`, range/enum: `0..65535`).
    pub reserved: Option<u16>,
    /// Total TLV length (`totaltlvlen`, range/enum: `0..65535`).
    pub totaltlvlen: Option<u16>,
    /// Flags (A=Ack, R=Reset) (`mwflags`, range/enum: `0..255`).
    pub mwflags: Option<u8>,
    /// Sequence number (`tlvseq`, range/enum: `0..4294967295`).
    pub tlvseq: Option<u32>,
}

impl<'a> MplsmacSpec {
    /// Applies a single parsed `mplsmac` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u16::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("totaltlvlen", FieldVal::U64(v)) => {
                self.totaltlvlen = Some(u16::try_from(*v).map_err(|_| "totaltlvlen out of range")?);
            }
            ("mwflags", FieldVal::U64(v)) => {
                self.mwflags = Some(u8::try_from(*v).map_err(|_| "mwflags out of range")?);
            }
            ("tlvseq", FieldVal::U64(v)) => {
                self.tlvseq = Some(u32::try_from(*v).map_err(|_| "tlvseq out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! MPLS PW Ethernet Control Word (RFC 4448/4385) (`pwethcw`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4385 / RFC 4448 (MPLS 0x8847 + CW nibble 0x0). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS PW Ethernet Control Word (RFC 4448/4385) (`pwethcw`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PwethcwSpec {
    /// 20-bit PW MPLS label (`label`, range/enum: `16..1048575`).
    pub label: Option<u32>,
    /// Control word flags (`flags`, range/enum: `0..15`).
    pub flags: Option<u8>,
    /// 2-bit fragmentation field (`frg`, range/enum: `0..3`).
    pub frg: Option<u8>,
    /// 6-bit length field (`cwlen`, range/enum: `0..63`).
    pub cwlen: Option<u8>,
    /// 16-bit sequence number (`cwseq`, range/enum: `0..65535`).
    pub cwseq: Option<u16>,
}

impl<'a> PwethcwSpec {
    /// Applies a single parsed `pwethcw` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("label", FieldVal::U64(v)) => {
                self.label = Some(u32::try_from(*v).map_err(|_| "label out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("frg", FieldVal::U64(v)) => {
                self.frg = Some(u8::try_from(*v).map_err(|_| "frg out of range")?);
            }
            ("cwlen", FieldVal::U64(v)) => {
                self.cwlen = Some(u8::try_from(*v).map_err(|_| "cwlen out of range")?);
            }
            ("cwseq", FieldVal::U64(v)) => {
                self.cwseq = Some(u16::try_from(*v).map_err(|_| "cwseq out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

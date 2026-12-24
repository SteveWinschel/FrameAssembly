//! MPLS-TP Protection State Coordination (RFC 6378 PSC) (`mplspsc`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6378 (GAL Label 13 + G-ACh 0x0024). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS-TP Protection State Coordination (RFC 6378 PSC) (`mplspsc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplspscSpec {
    /// PSC version (`ver`, range/enum: `0..3`).
    pub ver: Option<u8>,
    /// Request code (0=NR, 1=DNR, 4=RR, 5=EXER, 7=MS, 10=SF, 14=LO) (`req`, range/enum: `0..15`).
    pub req: Option<u8>,
    /// Protection type (`pt`, range/enum: `0..3`).
    pub pt: Option<u8>,
    /// Revertive flag (`rev`, range/enum: `bool`).
    pub rev: Option<bool>,
    /// Fault path (0=unspec, 1=working) (`fpath`, range/enum: `0..255`).
    pub fpath: Option<u8>,
    /// Data path (`dpath`, range/enum: `0..255`).
    pub dpath: Option<u8>,
    /// TLV length (`tlvlen`, range/enum: `0..65535`).
    pub tlvlen: Option<u16>,
}

impl<'a> MplspscSpec {
    /// Applies a single parsed `mplspsc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("req", FieldVal::U64(v)) => {
                self.req = Some(u8::try_from(*v).map_err(|_| "req out of range")?);
            }
            ("pt", FieldVal::U64(v)) => {
                self.pt = Some(u8::try_from(*v).map_err(|_| "pt out of range")?);
            }
            ("rev", FieldVal::Bool(v)) => self.rev = Some(*v),
            ("rev", FieldVal::Flag) => self.rev = Some(true),
            ("fpath", FieldVal::U64(v)) => {
                self.fpath = Some(u8::try_from(*v).map_err(|_| "fpath out of range")?);
            }
            ("dpath", FieldVal::U64(v)) => {
                self.dpath = Some(u8::try_from(*v).map_err(|_| "dpath out of range")?);
            }
            ("tlvlen", FieldVal::U64(v)) => {
                self.tlvlen = Some(u16::try_from(*v).map_err(|_| "tlvlen out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

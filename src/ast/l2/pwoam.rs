//! MPLS Pseudowire OAM (RFC 6478) (`pwoam`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6478 (GAL Label 13 + G-ACh 0x0027). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS Pseudowire OAM (RFC 6478) (`pwoam`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PwoamSpec {
    /// Refresh timer (`refreshtimer`, range/enum: `0..65535`).
    pub refreshtimer: Option<u16>,
    /// Total TLV length (`totaltlvlen`, range/enum: `0..65535`).
    pub totaltlvlen: Option<u16>,
    /// OAM flags (`oamflags`, range/enum: `0..255`).
    pub oamflags: Option<u8>,
    /// Status TLV type (`tlvtype`, range/enum: `0..65535`).
    pub tlvtype: Option<u16>,
    /// Status code (`code`, range/enum: `0..4294967295`).
    pub code: Option<u32>,
}

impl<'a> PwoamSpec {
    /// Applies a single parsed `pwoam` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("refreshtimer", FieldVal::U64(v)) => {
                self.refreshtimer =
                    Some(u16::try_from(*v).map_err(|_| "refreshtimer out of range")?);
            }
            ("totaltlvlen", FieldVal::U64(v)) => {
                self.totaltlvlen = Some(u16::try_from(*v).map_err(|_| "totaltlvlen out of range")?);
            }
            ("oamflags", FieldVal::U64(v)) => {
                self.oamflags = Some(u8::try_from(*v).map_err(|_| "oamflags out of range")?);
            }
            ("tlvtype", FieldVal::U64(v)) => {
                self.tlvtype = Some(u16::try_from(*v).map_err(|_| "tlvtype out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u32::try_from(*v).map_err(|_| "code out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}

//! MPLS Inferred Loss + Delay Measurement (RFC 6374 ILM+DM) (`mplspmilmdm`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6374 (GAL Label 13 + G-ACh 0x000E). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// MPLS Inferred Loss + Delay Measurement (RFC 6374 ILM+DM) (`mplspmilmdm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MplspmilmdmSpec {
    /// PM version (0) (`ver`, range/enum: `0..15`).
    pub ver: Option<u8>,
    /// Query/Response flags (`pmflags`, range/enum: `0..15`).
    pub pmflags: Option<u8>,
    /// Control code (`ctrlcode`, range/enum: `0..255`).
    pub ctrlcode: Option<u8>,
    /// Querier timestamp format (`qtf`, range/enum: `0..15`).
    pub qtf: Option<u8>,
    /// Responder timestamp format (`rtf`, range/enum: `0..15`).
    pub rtf: Option<u8>,
    /// Responder preferred timestamp format (`rptf`, range/enum: `0..15`).
    pub rptf: Option<u8>,
    /// PM session identifier (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
}

impl<'a> MplspmilmdmSpec {
    /// Applies a single parsed `mplspmilmdm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("pmflags", FieldVal::U64(v)) => {
                self.pmflags = Some(u8::try_from(*v).map_err(|_| "pmflags out of range")?);
            }
            ("ctrlcode", FieldVal::U64(v)) => {
                self.ctrlcode = Some(u8::try_from(*v).map_err(|_| "ctrlcode out of range")?);
            }
            ("qtf", FieldVal::U64(v)) => {
                self.qtf = Some(u8::try_from(*v).map_err(|_| "qtf out of range")?);
            }
            ("rtf", FieldVal::U64(v)) => {
                self.rtf = Some(u8::try_from(*v).map_err(|_| "rtf out of range")?);
            }
            ("rptf", FieldVal::U64(v)) => {
                self.rptf = Some(u8::try_from(*v).map_err(|_| "rptf out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
